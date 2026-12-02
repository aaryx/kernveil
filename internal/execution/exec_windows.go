//go:build windows

package execution

import "os/exec"

func configureCmd(cmd *exec.Cmd) {
	// Windows subprocesses run without shell wrapping; job-object containment awaits Mission 03+.
	_ = cmd
}

func killProcessTree(cmd *exec.Cmd) error {
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	return cmd.Process.Kill()
}
