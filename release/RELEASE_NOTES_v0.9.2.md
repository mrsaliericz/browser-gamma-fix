## Browser Gamma Fix v0.9.2 — Brave Origin support

### New

- **Brave Origin** is now detected and corrected alongside Brave, in both
  per-user (`%LOCALAPPDATA%\BraveSoftware\Brave-Origin`) and system-wide
  (`Program Files\BraveSoftware\Brave-Origin`) installations. Brave and
  Brave Origin installed side by side are handled as separate browsers.

### Validation

- Read-only analysis of Brave Origin 158.1.100.62 (Chromium 158.0.8127.108)
  produced a complete plan with the verified strict analyzers
  (`gamma=strict, output=strict`, 94 GPU gamma writes).
- The daily compatibility report now also covers Brave Origin.
- New test for the Brave Origin install locations.

Thanks to the user who asked for Brave Origin on GitHub.
