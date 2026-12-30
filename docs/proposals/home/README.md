# Proposal: a device-first home page (OpenDroid)

This folder is a **design proposal, not build input**: nothing here is compiled (it sits outside
`app/src`). The same code runs in the fork
[Awdndczs/OpenDroid](https://github.com/Awdndczs/OpenDroid) (`dev.idroid.open`), where it is the
app's first screen.

## What it looks like

- One page of installed systems, two columns of square cards, each card showing the device kind's
  line icon, the model and the iOS/macOS version. Long press a card for its settings; the ball at
  the bottom right opens the add-device flow.
- The chrome is a floating soft-glass capsule at the bottom: a draggable slider between *Devices*
  and *Settings* (the page follows the finger, 40 % of the width and a flick both page it) and a
  round *add* ball on the right. The slider's position is derived from the page's own progress —
  one source of truth, so a release animates to the page it chose instead of jumping back.
- Every surface is the same soft glass: the capsule (`BarGlass.kt`), cards and dialogs
  (`GlassDialogs.kt`). Every element is a MIUIX component (`top.yukonga.miuix.kmp`), so type,
  switches and buttons follow the system's density and dark mode.
- Settings is **not another Activity**: it is a page stack inside the same Compose tree
  (`SettingsShell.kt`, `SettingsPages.kt`), opened by the slider, the launcher's long press or a
  card's long press, and a page opens by sliding in from the right edge.
- The add flow is three steps in the same page stack — kind, model, version — then the firmware
  download, which also lives in the stack rather than in a separate screen.
- No app-drawn overlay ever covers a running system: the guest's picture is the screen, and Back
  is the way out.

## What it needs from the app

The page is written against the fork's multi-instance layer, which is why it cannot be dropped in
as-is:

| Used here | In this proposal |
| --- | --- |
| `Instances.list()` / `Instances.Instance` | one record per installed system (kind, model, version, its own `files/instances/<id>` home) |
| `Kernel.home(instance)` | the boot, log and socket paths of that instance |
| `Setup`, `DownloadService`, `DownloadProgress` | the add flow's firmware download |
| `Device`, `DeviceTier`, `UpdateCheck`, `ThemePrefs` | kinds and icons, firmware catalogs, the update offer, the theme |

On a single-install tree the same page would read the one installed system instead of a list, and
the instance table disappears.

## Files

| File | Lines | What |
| --- | --- | --- |
| `HomeActivity.kt` | ~1270 | the whole home: device page, bottom bar, the three pick pages, the download page, the settings entry points |
| `SettingsShell.kt` | ~490 | the settings page stack, its glass cards, the shared dialogs |
| `SettingsPages.kt` | ~1510 | the settings rows themselves |
| `MacDesktopPage.kt` | ~540 | the Mac guest's window |
| `BarGlass.kt` | ~120 | the capsule's soft-glass style and the card modifier |
| `GlassDialogs.kt` | ~150 | every modal drawn on the same glass card with the same MIUIX parts |
| `GuestPane.kt`, `PackageEnable.kt`, `CrashGuard.kt` | ~200 | the guest surface, the package switch, the crash guard |

Dependencies the page adds: `top.yukonga.miuix.kmp:miuix-ui-android` and
`com.github.HaoZai000.SoftGlass:softglass` (JitPack).

## Questions for the maintainers

1. Is a device-first home page wanted upstream at all, given `ui/Settings.kt` and the current
   launcher?
2. If yes, should it be ported to the single-install model (no instance list) as a first step?
3. Is a MIUIX + SoftGlass look acceptable for it, or should the same layout be drawn with the
   existing `ui/` kit?
