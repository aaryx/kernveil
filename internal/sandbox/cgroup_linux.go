//go:build linux && amd64

package sandbox

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const cgroupRoot = "/sys/fs/cgroup"

// cgroupLease manages one ephemeral session cgroup v2 subtree for aggregate
// memory, PID, CPU quota, and atomic descendant termination.
type cgroupLease struct {
	dir     string
	relPath string
}

func setupSessionCgroup(sessionID string, limits Limits) (*cgroupLease, error) {
	if !limits.HasCgroupPolicy() {
		return nil, nil
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(cgroupRoot, &st); err != nil {
		return nil, fmt.Errorf("%w: cgroup v2 unavailable at %s: %v", ErrCapabilityUnavailable, cgroupRoot, err)
	}
	const cgroup2Magic = 0x63677270
	if uint32(st.Type) != cgroup2Magic {
		return nil, fmt.Errorf("%w: %s is not a unified cgroup v2 hierarchy", ErrCapabilityUnavailable, cgroupRoot)
	}

	parentDir, err := resolveWritableCgroupParent(limits.CgroupParentPath)
	if err != nil {
		return nil, err
	}

	needed := requiredCgroupControllers(limits)
	if err := ensureCgroupControllers(parentDir, needed); err != nil {
		return nil, err
	}

	leaseName := "kernveil-" + sessionID
	dir := filepath.Join(parentDir, leaseName)
	if err := os.Mkdir(dir, 0o700); err != nil {
		return nil, fmt.Errorf("%w: create session cgroup %s: %v", ErrCapabilityUnavailable, dir, err)
	}
	lease := &cgroupLease{
		dir:     dir,
		relPath: strings.TrimPrefix(dir, cgroupRoot),
	}
	if lease.relPath == "" {
		lease.relPath = "/" + leaseName
	}

	if err := lease.applyLimits(limits); err != nil {
		_ = os.Remove(dir)
		return nil, err
	}
	return lease, nil
}

func requiredCgroupControllers(limits Limits) []string {
	var ctrls []string
	if limits.CgroupMemoryMaxMB > 0 {
		ctrls = append(ctrls, "memory")
	}
	if limits.CgroupPIDsMax > 0 {
		ctrls = append(ctrls, "pids")
	}
	if limits.CgroupCPUQuotaPct > 0 {
		ctrls = append(ctrls, "cpu")
	}
	return ctrls
}

func resolveWritableCgroupParent(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		cleaned := path.Clean(explicit)
		if !strings.HasPrefix(cleaned, cgroupRoot) || strings.Contains(cleaned, "..") {
			return "", fmt.Errorf("%w: invalid cgroup_parent_path %q", ErrCapabilityUnavailable, explicit)
		}
		info, err := os.Stat(cleaned)
		if err != nil || !info.IsDir() {
			return "", fmt.Errorf("%w: cgroup_parent_path %q unavailable: %v", ErrCapabilityUnavailable, cleaned, err)
		}
		return cleaned, nil
	}

	candidates := []string{}
	if selfRel, err := readSelfCgroupRelPath(); err == nil && selfRel != "" && selfRel != "/" {
		candidates = append(candidates, cgroupRoot+selfRel)
	}
	candidates = append(candidates, cgroupRoot)

	var errs []string
	for _, cand := range candidates {
		info, err := os.Stat(cand)
		if err != nil || !info.IsDir() {
			continue
		}
		probe := filepath.Join(cand, fmt.Sprintf("kernveil-cg-probe-%d", os.Getpid()))
		if err := os.Mkdir(probe, 0o700); err == nil {
			_ = os.Remove(probe)
			return cand, nil
		} else {
			errs = append(errs, fmt.Sprintf("%s: %v", cand, err))
		}
	}
	return "", fmt.Errorf("%w: no writable delegated cgroup v2 parent (%s)", ErrCapabilityUnavailable, strings.Join(errs, "; "))
}

func readSelfCgroupRelPath() (string, error) {
	raw, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "0::") {
			return strings.TrimSpace(strings.TrimPrefix(line, "0::")), nil
		}
	}
	return "", nil
}

func ensureCgroupControllers(parentDir string, needed []string) error {
	if len(needed) == 0 {
		return nil
	}
	availRaw, err := os.ReadFile(filepath.Join(parentDir, "cgroup.controllers"))
	if err != nil {
		return fmt.Errorf("%w: read cgroup.controllers in %s: %v", ErrCapabilityUnavailable, parentDir, err)
	}
	availSet := make(map[string]struct{})
	for _, f := range strings.Fields(string(availRaw)) {
		availSet[f] = struct{}{}
	}
	for _, ctrl := range needed {
		if _, ok := availSet[ctrl]; !ok {
			return fmt.Errorf("%w: cgroup v2 controller %q not available in %s (available: %s)", ErrCapabilityUnavailable, ctrl, parentDir, strings.TrimSpace(string(availRaw)))
		}
	}

	subRaw, err := os.ReadFile(filepath.Join(parentDir, "cgroup.subtree_control"))
	if err != nil {
		return fmt.Errorf("%w: read cgroup.subtree_control in %s: %v", ErrCapabilityUnavailable, parentDir, err)
	}
	subSet := make(map[string]struct{})
	for _, f := range strings.Fields(string(subRaw)) {
		subSet[f] = struct{}{}
	}
	var addOps []string
	for _, ctrl := range needed {
		if _, ok := subSet[ctrl]; !ok {
			addOps = append(addOps, "+"+ctrl)
		}
	}
	if len(addOps) == 0 {
		return nil
	}
	if err := os.WriteFile(filepath.Join(parentDir, "cgroup.subtree_control"), []byte(strings.Join(addOps, " ")), 0o600); err != nil {
		return fmt.Errorf("%w: enable cgroup v2 controllers %v in %s: %v", ErrCapabilityUnavailable, addOps, parentDir, err)
	}
	return nil
}

func (c *cgroupLease) applyLimits(limits Limits) error {
	if limits.CgroupMemoryMaxMB > 0 {
		bytesVal := int64(limits.CgroupMemoryMaxMB) << 20
		valStr := strconv.FormatInt(bytesVal, 10)
		memFile := filepath.Join(c.dir, "memory.max")
		if err := os.WriteFile(memFile, []byte(valStr), 0o600); err != nil {
			return fmt.Errorf("write cgroup memory.max=%s: %w", valStr, err)
		}
		got, err := os.ReadFile(memFile)
		if err != nil || strings.TrimSpace(string(got)) != valStr {
			return fmt.Errorf("verify cgroup memory.max failed (want %s got %q err=%v)", valStr, strings.TrimSpace(string(got)), err)
		}
		swapFile := filepath.Join(c.dir, "memory.swap.max")
		if _, statErr := os.Stat(swapFile); statErr == nil {
			if err := os.WriteFile(swapFile, []byte("0"), 0o600); err != nil {
				return fmt.Errorf("disable cgroup swap (memory.swap.max=0): %w", err)
			}
		}
	}
	if limits.CgroupPIDsMax > 0 {
		valStr := strconv.Itoa(limits.CgroupPIDsMax)
		pidsFile := filepath.Join(c.dir, "pids.max")
		if err := os.WriteFile(pidsFile, []byte(valStr), 0o600); err != nil {
			return fmt.Errorf("write cgroup pids.max=%s: %w", valStr, err)
		}
		got, err := os.ReadFile(pidsFile)
		if err != nil || strings.TrimSpace(string(got)) != valStr {
			return fmt.Errorf("verify cgroup pids.max failed (want %s got %q err=%v)", valStr, strings.TrimSpace(string(got)), err)
		}
	}
	if limits.CgroupCPUQuotaPct > 0 {
		const periodUS = 100000
		quotaUS := limits.CgroupCPUQuotaPct * 1000
		valStr := fmt.Sprintf("%d %d", quotaUS, periodUS)
		cpuFile := filepath.Join(c.dir, "cpu.max")
		if err := os.WriteFile(cpuFile, []byte(valStr), 0o600); err != nil {
			return fmt.Errorf("write cgroup cpu.max=%s: %w", valStr, err)
		}
		got, err := os.ReadFile(cpuFile)
		if err != nil || strings.TrimSpace(string(got)) != valStr {
			return fmt.Errorf("verify cgroup cpu.max failed (want %s got %q err=%v)", valStr, strings.TrimSpace(string(got)), err)
		}
	}
	return nil
}

func (c *cgroupLease) attachPID(pid int) error {
	if c == nil {
		return nil
	}
	procsFile := filepath.Join(c.dir, "cgroup.procs")
	if err := os.WriteFile(procsFile, []byte(strconv.Itoa(pid)), 0o600); err != nil {
		return fmt.Errorf("attach pid %d to cgroup %s: %w", pid, c.dir, err)
	}
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return fmt.Errorf("verify /proc/%d/cgroup: %w", pid, err)
	}
	if !strings.Contains(string(raw), "0::"+c.relPath) {
		return fmt.Errorf("pid %d cgroup verification mismatch (want %q, got %q)", pid, c.relPath, strings.TrimSpace(string(raw)))
	}
	return nil
}

func (c *cgroupLease) cleanup() {
	if c == nil || c.dir == "" {
		return
	}
	killFile := filepath.Join(c.dir, "cgroup.kill")
	if _, err := os.Stat(killFile); err == nil {
		_ = os.WriteFile(killFile, []byte("1"), 0o600)
	}
	for i := 0; i < 10; i++ {
		if err := os.Remove(c.dir); err == nil || os.IsNotExist(err) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
