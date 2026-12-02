# Local skill inventory

31 standalone collections, 0 Git repositories, 2185 files, 0 links. Source origins/revisions are unverified unless evidence is explicitly recorded; no abandonment inference from timestamps. All definitions and supporting text were scanned, relevant definitions examined. Excluded scripts were not exhaustively audited. Central library is read-only.

## animate ? P3

Build an animation from scratch, making the decisions in the order that determines whether it feels right — should it animate at all, what purpose, which tool, which properties, which curve and duration, how it interrupts, how it exits. Writes the implementation. Use when asked to animate something, add motion, make a component feel alive, or build a transition. For critiquing existing motion use review-animations; for auditing a whole codebase use improve-animations.

- source_path: D:\Project\Skills\animate\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 350e0f0d0f8b0d62b78959909d1d8d4ac8a0d69e5d9617fc24c54956cb0f6f2d
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate-expo', 'design', 'find-animation-opportunities', 'gestures', 'improve-animations', 'pick-ui-library', 'review-animations', 'slides']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (1 files).

## animate-expo ? P3

Build animations in React Native and Expo, making the decisions in the order that determines whether they feel right — should it animate, which thread it runs on, which properties, spring or timing, how the gesture hands off, how it degrades. Writes the implementation with Reanimated, Gesture Handler, Expo Router and expo-haptics. Use when animating anything in an Expo app, adding gestures, sheets, screen transitions, press feedback or haptics, or fixing motion that stutters on device. For web animation use `animate`.

- source_path: D:\Project\Skills\animate-expo\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 7a3dd553e23e15959ce8b3ec8cd4c1605c0d2e576c3a484a13b989e0700a48dc
- license: UNVERIFIED: no license found in skill folder
- required_tools: ['node', 'npm', 'npx']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design', 'gestures']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (1 files).

## animation-performance ? P3

Keep web animations inside the frame budget — animate composite-only properties, keep motion off the main thread when the page is busy, and find the cause when an animation drops frames. Covers the layout/paint/composite pipeline, cheaper property swaps, CSS vs WAAPI vs requestAnimationFrame, Motion's hardware-accelerated path, React re-rendering per frame, inherited CSS variable recalculation, blur cost, and when `will-change` actually helps. Use when an animation is janky, choppy, stutters, or drops frames; when choosing which property to animate; when deciding between CSS and JS animation on performance grounds; or when reaching for `will-change` or GPU layers. For choosing easing, duration, or whether to animate at all use animate; for reviewing motion as a whole use review-animations.

- source_path: D:\Project\Skills\animation-performance\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 071c9d9473870315b6fc3c0a9c769cb63979b62fd6e67bb8f7a2111b3385ce5c
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'animate-expo', 'design', 'gestures', 'review-animations']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## animation-vocabulary ? P3

Reverse-lookup glossary that turns a vague description of a web animation or motion effect into its exact term ("the bouncy thing when a popover opens" → Pop in; "the iOS rubber-band scroll" → Rubber-banding). Use when the user asks "what's it called when…", or describes a motion effect without knowing its name and wants the right word to prompt an AI or designer with. For naming an effect, not designing or building one.

- source_path: D:\Project\Skills\animation-vocabulary\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: bd473dae686e85f6f82799aa7ef2aa11d357ddf3625de000fd8f28ea747562a4
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design', 'slides']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## apple-design ? P3

Apple's approach to interface design and fluid, physical motion, translated for the web. Use when building or reviewing gesture-driven UI, spring animations, drag/swipe/sheet interactions, momentum and interruptible transitions, translucent materials and depth, typography (optical sizing, tracking, leading), reduced-motion, or the design foundations (feedback, spatial consistency, restraint) behind Apple-style interfaces.

- source_path: D:\Project\Skills\apple-design\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: bcab965ec01d05101b817714f8ccaf68632d1697b822f65718e811119a77c049
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design', 'gestures', 'prototype', 'slides']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## ask-sonner ? P3

Guide to Sonner, the React toast library — install and wire up the Toaster, pick the right toast() call, promise and loading toasts, updating, dismissing and persisting toasts, styling, theming and icons, positioning and multiple toasters. Use when working with Sonner or troubleshooting it — toasts that don't appear, appear twice, lose their styles, ignore Tailwind classes, sit behind a modal, or don't follow dark mode.

- source_path: D:\Project\Skills\ask-sonner\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: bc59ef252d11095cb7722be0ed6c0b882dcd4ae06cd64b3842709a89ab868c1a
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['design', 'design-system']
- security_concerns: ['External publication capabilities']
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (1 files).

## awesome-design-md ? P3

Curated collection of 84+ production DESIGN.md specifications from iconic developer-focused and consumer brands (Stripe, Linear, Apple, Vercel, Supabase, Airbnb, Figma, Raycast, Resend, PostHog, etc.). Use when styling, designing, or revamping an interface to match a specific brand's aesthetic, or when creating a cohesive DESIGN.md design system with real tokens, color palettes, typography scales, layout rules, and components.

- source_path: D:\Project\Skills\awesome-design-md\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: e1a3b273ea9c8c6af63f9c6d8da809dd752e3a0209486c42e7afb5ae4af186ea
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['brand', 'design']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (168 files).

## banner-design ? P3

Design banners for social media, ads, website heroes, creative assets, and print. Multiple art direction options with optional generated or supplied visuals. Actions: design, create, generate banner. Platforms: Facebook, Twitter/X, LinkedIn, YouTube, Instagram, Google Display, website hero, print. Styles: minimalist, gradient, bold typography, photo-based, illustrated, geometric, retro, glassmorphism, 3D, neon, duotone, editorial, collage.

- source_path: D:\Project\Skills\banner-design\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 7dcd32451ad9d68e79d5bd8ac5124c34e296c91ffccff8513ed4f084f97cfede
- license: MIT
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['brand', 'design']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (1 files).

## brand ? P3

Brand voice, visual identity, messaging frameworks, asset management, brand consistency. Activate for branded content, tone of voice, marketing assets, brand compliance, style guides.

- source_path: D:\Project\Skills\brand\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 84da888d23301534e5fdd3ae27a51323bfb75a446df13f0f242934c03eb0046a
- license: UNVERIFIED: no license found in skill folder
- required_tools: ['node']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['design']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (17 files).

## break-ui ? P2

Try to break a piece of UI by feeding it worst-case data — long names, unbreakable emails, one-letter names, missing fields, huge counts, zero items, long labels, non-Latin text, emoji, extreme numbers — then render it behind a "Demo data / Worst case" toggle and report everything that broke, with the fix for each. Use when the user asks to stress-test, break, or find edge cases in a component or screen, or to "try the worst case". For visual design critique use emil-design-eng; for motion use review-animations.

- source_path: D:\Project\Skills\break-ui\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: c162e1a2f0ce720cc774b336089c7c4af01bb141bdca8dd7491b8727193ad11c
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['design', 'emil-design-eng', 'prototype', 'review-animations']
- security_concerns: []
- relevance: Optional adversarial UI/browser testing; not Go or MCP conformance
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (1 files).

## choreograph ? P3

Coordinate several elements that animate together — decide what moves, in what order, how much they overlap, and what stays still — so a group reads as one intentional motion instead of a pile of separate animations. Use when building or fixing a staggered list, a hero entrance, a view swap inside a container, a multi-step flow, an element leaving while its siblings close the gap, a morph between rich states, or any interaction with several moving parts (icon + background + lines, panel + content, items flying into a target). Triggers on — stagger, staggerChildren, delayChildren, animation-delay, sequence, sequencing, orchestration, choreography, cascade, wave, timeline, "one after another", "at the same time", crossfade, popLayout, mode="wait", AnimatePresence mode, hero entrance, list entrance, multi-step, step transition, morph, useAnimate, Promise.all animations, "feels mechanical", "feels robotic", "too much going on", "feels slow to open".

- source_path: D:\Project\Skills\choreograph\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 5de3f7d0fbdb411fb64027b3865fe2251b11c86ea2bd7a95549ecdeea70f2b09
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design', 'find-animation-opportunities', 'remove-animations', 'slides']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (1 files).

## design ? P3

Comprehensive design skill: brand identity, design tokens, UI styling, logo generation (55 styles, Gemini, Atlas Cloud, or MuAPI AI), corporate identity program (50 deliverables, CIP mockups), HTML presentations (Chart.js), banner design (22 styles, social/ads/web/print), icon design (15 styles, SVG, Gemini 3.1 Pro), social photos (HTML→screenshot, multi-platform). Actions: design logo, create CIP, generate mockups, build slides, design banner, generate icon, create social photos, social media images, brand identity, design system. Platforms: Facebook, Twitter, LinkedIn, YouTube, Instagram, Pinterest, TikTok, Threads, Google Ads.

- source_path: D:\Project\Skills\design\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: e6f0efb2e62479082d941a183b5e2c6afb16eef272df1dbb69eee8c503ed2034
- license: MIT
- required_tools: ['python', 'python3']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['brand', 'design-system', 'slides', 'ui-styling', 'ui-ux-pro-max']
- security_concerns: ['Dependency installation instructions', 'Credential or browser-state handling', 'External publication capabilities']
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (37 files).

## design-system ? P3

Token architecture, component specifications, and slide generation. Three-layer tokens (primitive→semantic→component), CSS variables, spacing/typography scales, component specs, strategic slide creation. Use for design tokens, systematic design, brand-compliant presentations.

- source_path: D:\Project\Skills\design-system\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: b335d0e957a8241c28e5c2a6c3341fbedd6252a0f5356ccbb52e1ec84db3a00d
- license: MIT
- required_tools: ['node', 'npm', 'python']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['brand', 'design', 'slides', 'ui-styling']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (27 files).

## emil-design-eng ? P3

This skill encodes Emil Kowalski's philosophy on UI polish, component design, animation decisions, and the invisible details that make software feel great.

- source_path: D:\Project\Skills\emil-design-eng\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: f66556037b4c416dd23a5176303f00337b945343cfa70fee1f4c774fa856c7a9
- license: UNVERIFIED: no license found in skill folder
- required_tools: ['npm']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design', 'gestures']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## find-animation-opportunities ? P3

Search a codebase or UI for places that don't animate but should, and reject everything that shouldn't. Read-only; it proposes motion with exact values, it does not implement it. Use when the user asks "what could be animated here?" or wants to "make this feel more alive". For fixing existing animations, use improve-animations or review-animations instead.

- source_path: D:\Project\Skills\find-animation-opportunities\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 59646cf5cde38dd146334ae791501d335d049a57c436c0eb8b895b68db96fb70
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design', 'improve-animations', 'review-animations']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## gestures ? P3

Build drag, swipe, and sheet interactions that track the finger 1:1 and stay interruptible. Use when building or fixing anything the user drags, swipes, flings, holds, or dismisses with a gesture — drawers, sheets, swipe-to-dismiss toasts and cards, drag-to-reorder, pull-to-refresh, hold-to-confirm — or when a gesture feels laggy, disconnected from the finger, jumps on release, or can't be caught mid-animation. Triggers on — gesture, drag, draggable, swipe, swipe to dismiss, fling, momentum, velocity, drawer, sheet, bottom sheet, snap points, Vaul, dragConstraints, dragElastic, dragMomentum, onDragEnd, whileDrag, useMotionValue, rubber-band, overscroll, pull to refresh, hold to delete, press and hold, touch-action, dismiss threshold, "doesn't follow my finger", "jumps when I let go", "can't grab it mid-animation".

- source_path: D:\Project\Skills\gestures\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: bca58c26ad03b499548f40f3271e861b6516941d746fbd2c70d9e02c62e09eb1
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'animation-performance', 'pick-ui-library', 'slides']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## impeccable ? QUARANTINED

Use when the user wants to design, redesign, shape, critique, audit, polish, simplify, harden, animate, or otherwise improve a frontend interface: websites, landing pages, dashboards, product UI, components, forms, settings, onboarding, empty states, and native iOS or Android screens. Handles UX review, hierarchy, layout, typography, color, motion, UX copy, accessibility, responsive behavior, edge cases, and capturing or documenting design systems (DESIGN.md, tokens). Also for making bland UI bolder, loud UI quieter, or ambitious visual effects. Not for backend-only or non-UI tasks.

- source_path: D:\Project\Skills\impeccable\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: b93158704d429a08091b6550f8ac3fb3f820a73fff33c6e42dcc92909523cd1e
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design']
- security_concerns: ['Automatic execution hooks require separate review', 'Setup downloads/executes binary on first use; unreviewed execution dependency']
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (62 files).

## improve-animations ? P3

Survey a codebase's animation and motion code as a senior motion advisor, then produce a prioritized audit and self-contained implementation plans for other agents (or cheaper models) to execute. Read-only on source code — it plans improvements, it does not apply them. Use when the user asks to "improve the animations", "audit the motion", "make this app feel better", or wants a roadmap of animation fixes rather than a review of a single diff.

- source_path: D:\Project\Skills\improve-animations\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 4c57bd88188834434022b8ea0ea47f361963db5746198a7ce752eaef9ac221db
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design', 'gestures', 'review-animations']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (2 files).

## mobile-native ? P3

Make a web app feel native on a phone — the small CSS and meta-tag fixes that separate "a website in a browser" from something that feels installed. Covers sticky hover states, tap highlight flashes, the 100vh bug, inputs that zoom the page, laggy taps, pull-to-refresh hijacking scroll, content under the notch, long-press selecting button text, carousels that scroll the wrong way, mismatched status bars, and the rule that you test on real hardware. Use when a web app is being built for or reviewed on mobile, when something "works in Chrome but feels wrong on my phone", when building a PWA, a bottom sheet, a carousel, a full-screen layout, or any touch interaction. For motion itself use animate; for React Native use animate-expo.

- source_path: D:\Project\Skills\mobile-native\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 0952ba031c849ba11dcefa4755f178457b9bca6a794e9bb6fc725aa1c1cc0dea
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'animate-expo', 'brand', 'design', 'review-animations', 'slides']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## pick-ui-library ? P3

Pick the right library for a given frontend task from a curated, opinionated list — numbers, OTP inputs, charts, command menus, virtualization, drag and drop, toasts, state, styling, and more. Only runs when explicitly invoked; it does not trigger on its own.

- source_path: D:\Project\Skills\pick-ui-library\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 6a3532136cf7f2a82dcfd8f7edd84787739749d8a9c1a8081534ee549d284de4
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: []
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## playwright-cli ? P2

Automate browser interactions, test web pages and work with Playwright tests.

- source_path: D:\Project\Skills\playwright-cli\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: b07a6cbe4e5b638046fe0b9df0e84783cb9899f0aed3db1eef915601c3260a64
- license: UNVERIFIED: no license found in skill folder
- required_tools: ['gh', 'npm', 'npx', 'playwright-cli']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['design']
- security_concerns: ['Dependency installation instructions', 'Credential or browser-state handling', 'External publication capabilities', 'Destructive operations present']
- relevance: Optional adversarial UI/browser testing; not Go or MCP conformance
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (10 files).

## prototype ? P3

Build multiple genuinely different versions of a UI piece you describe, rendered behind a visual picker so you can flip through them live and promote the one that feels right. Only runs when explicitly invoked; it does not trigger on its own.

- source_path: D:\Project\Skills\prototype\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: c7e70974979da914e45040a3ce31865fb94e7faef09c2cf188d19881a46eda42
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['design', 'improve-animations', 'pick-ui-library', 'review-animations']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (1 files).

## remove-animations ? P3

Find the animations an interface doesn't need and remove them — motion on keyboard actions, high-frequency surfaces, functional data, and decoration with no purpose — then clean up what they leave behind. Edits code, but only to subtract; it never adds or retunes motion. Use when the user says the app "feels slow", "has too much animation", "feels over-animated", wants to "tone down the motion", or asks what animations to remove. For finding places that should animate, use find-animation-opportunities; for fixing animations that should stay, use improve-animations or review-animations.

- source_path: D:\Project\Skills\remove-animations\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 2931a063aa02b80e1b40c5f20a9748af095e8cddb2c58b0fe3a47e71ea61c701
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design', 'find-animation-opportunities', 'improve-animations', 'review-animations']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## review-animations ? P3

Reviews animation and motion code against a high craft bar derived from Emil Kowalski's design engineering philosophy. Default to flagging; approval is earned.

- source_path: D:\Project\Skills\review-animations\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 7daf5ce2a323ab8b1e846e3071d39732c1a32004341ca9ca6589d58757c978d2
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'design', 'gestures']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (1 files).

## slides ? P3

Create strategic HTML presentations with Chart.js, design tokens, responsive layouts, copywriting formulas, and contextual slide strategies.

- source_path: D:\Project\Skills\slides\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 067a0d4a796713e0d2345eee313e51b12a1cc8310800c61c33ba73657fe98cd8
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['brand', 'design']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (5 files).

## taste-skill ? QUARANTINED

tasteskill 2.5.1, the anti-slop frontend skill. Builds professional company websites at the level of figma.com and x.ai: plain copy in a voice of its own, one system, one section per screen, equal edges, real photographs and real product UI (licensed stand-in photographs when the client has none; a product render only when the brief asks for 3D), a hero entrance and one or two dealt moments on every page, shader effects and scenes only on tech, gaming and software pages, quiet micro-interactions, and a checker and finish gate that enforce it in a real browser. Use this whenever you build, design, redesign, restyle, polish or review a landing page, company, product, shop, cafe, hotel, studio, SaaS, AI, developer-tool or game site, as static HTML/CSS or inside an existing React, Next.js, Vue, Svelte, Astro or Tailwind project, or when the user says a page looks generic, templated or "AI-made".

- source_path: D:\Project\Skills\taste-skill\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 994d73f6ea1638595bfd27bdc883602828fe46891f5d074aadd4ebf90e856a54
- license: UNVERIFIED: no license found in skill folder
- required_tools: ['node']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['brand', 'design']
- security_concerns: ['Automatic execution hooks require separate review']
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (1630 files).

## ui-styling ? P3

Create beautiful, accessible user interfaces with shadcn/ui components (built on Radix UI + Tailwind), Tailwind CSS utility-first styling, and canvas-based visual designs. Use when building user interfaces, implementing design systems, creating responsive layouts, adding accessible components (dialogs, dropdowns, forms, tables), customizing themes and colors, implementing dark mode, generating visual designs and posters, or establishing consistent styling patterns across applications.

- source_path: D:\Project\Skills\ui-styling\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 42cc78e19287fdc0e6fb738ca3ee46cbe9e5bdbc18a817f3aa9b80918434e047
- license: MIT
- required_tools: ['npm', 'npx', 'python']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['brand', 'design', 'design-system']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (97 files).

## ui-ux-pro-max ? P3

UI/UX design intelligence for web, mobile, and desktop. This skill should be used when designing, building, reviewing, or fixing interfaces, including pages, components, design systems, accessibility, interaction, responsive layout, typography, color, charts, and stack-specific UI implementation. Searchable local data: 80 searchable styles (51 active), 192 product palettes and reasoning profiles, 74 font pairings, 120 UX guidelines, 105 icons, 17 GSAP presets, 25 chart types, and 22 stacks.

- source_path: D:\Project\Skills\ui-ux-pro-max\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 43d1c5add9a2bcad87bce49cef5159f77fd6252bf78f1f2d98e50600d7861f7d
- license: UNVERIFIED: no license found in skill folder
- required_tools: ['python', 'python3']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['choreograph', 'design', 'design-system']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (77 files).

## unslop ? P3

Turns vibecoded, AI-looking UI into a designed interface with its own character. Finds a direction from the product itself, then fixes spacing, color, icons, copy, type, layout, details, visuals and motion in that order, and can generate a real hero visual with an image tool when one is available. Use when the user asks to unslop, polish, clean up or redesign a screen so it stops looking AI-generated, or when a UI shows the usual tells like purple gradients, glows, gradient text, emoji labels, "New ✨" badges, glossy blobs, uppercase tracked labels, pulsing elements or uneven spacing. Works on React, Tailwind, HTML and CSS, for dashboards, apps and landing pages.

- source_path: D:\Project\Skills\unslop\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: UI/browser engineering
- applicable_languages: ['JavaScript', 'TypeScript', 'CSS', 'HTML']
- source_revision: None
- source_sha256: 204dd280726e337f85d315ddcda2f7c7b2d7abbacee4134c8eed240030f01912
- license: CC-BY-4.0
- required_tools: ['node']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['animate', 'brand', 'design']
- security_concerns: []
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (13 files).

## unslop-writing ? P2

Cut AI tells and clichés from any text, prose, communication, documentation, marketing copy, or comments. Removes fake enthusiasm, sycophantic chatbot tone, superficial -ing clauses, AI vocabulary ('delve', 'tapestry', 'crucial', 'testament'), em-dash overuse, and passive voice. Use whenever editing or reviewing text to make it sound human, concrete, direct, and authentic.

- source_path: D:\Project\Skills\unslop-writing\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: Documentation
- applicable_languages: []
- source_revision: None
- source_sha256: 77c3f05857a67b1a3bd3e45e32dd2217c764e0474daecf828c0c4b93c79240b3
- license: UNVERIFIED: no license found in skill folder
- required_tools: []
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['unslop']
- security_concerns: []
- relevance: Optional documentation editing
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

## write-swift ? P3

How to write modern Swift well — modeling with value types, Swift 6 data-race safety and approachable concurrency (@concurrent, main-actor-by-default, actors, task groups), protocols and generics (some vs any), API design, performance and ARC, Swift Testing, macros, and the modern language features agents don't know about yet. Use when writing, reviewing, or migrating Swift, or when a concurrency error, a hang, a data race, a retain cycle, or a performance problem needs fixing.

- source_path: D:\Project\Skills\write-swift\SKILL.md
- repository_name: None
- upstream_repository_url: None
- engineering_domain: Swift engineering
- applicable_languages: ['Swift']
- source_revision: None
- source_sha256: 7ff7bdc61fe95535b2be82af72e5e948599b72ccf189a6ac9038c6297bd934f5
- license: UNVERIFIED: no license found in skill folder
- required_tools: ['node']
- external_dependencies: Review tool commands and supporting files before any use; not installed
- skill_dependencies: ['design']
- security_concerns: ['External publication capabilities']
- relevance: Outside runtime security platform scope
- activation_decision: Excluded: scope or provenance/license verification needed
- maintenance: Unknown: no Git metadata; timestamps do not establish upstream maintenance

Supporting files and static flags: see corresponding JSON record (0 files).

