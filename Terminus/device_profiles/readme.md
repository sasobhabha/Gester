# Device profiles

Exact machine/build records used while deriving Terminus target profiles.
They are evidence for bring-up, not runtime-loaded configuration; the active
table lives in [target_profile.m](../sources/krw/target_profile.m).

Kernel addresses, ANE geometry and build metadata are never transferred
between profile rows.

## Runtime-validated ports

- `iPhone18,1` / `24A446` (iPhone 17 Pro, iOS 27.0.1): mapped kernel
  read/write, the acknowledged bulk session and the SpringBoard RemoteCall
  overlay are runtime-validated on the exact kernel and AppleH16ANEInterface
  artifacts recorded in the profile. RemoteCall cleanup is boot-scoped and
  requires a reboot. This is not a root, persistence, SPTM-bypass, or
  complete-jailbreak claim.
