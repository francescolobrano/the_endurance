# Changelog

## 0.9.1 (pre-release)

### Added
- **Phone view** tab in the Mac control window: the same page the phones see, at phone size. It is loaded only while the tab is open.
- **Keep awake** in the window menu: while The Endurance is open the display stays on, the Mac does not sleep and the screensaver does not start (battery or AC). Nothing is changed in System Settings.

### Changed
- New look, dark theme: octagons everywhere (indicators, cues, tags, tabs, buttons, fields and panels), each drawn with one continuous outline. The CPU, RAM and app indicators are regular octagons.
- The Call overlay on the phone page is an octagon.

### Removed
- **QLab sync** (main to backup): removed completely, from the window, the menu, the Network tab and the server.
- **Keynote** as a key app: no useful information could be read from it. A saved Keynote choice falls back to QLab. The beta key apps are unchanged.

### Fixed
- Pull info and Call failed when the Mac name had a curly apostrophe (for example "John's MacBook"): the name in the HTTP header is now plain ASCII.
- The monitor did not start when the app was inside a folder with spaces in its name.
- Removed an old copy of the launcher (`launcher_t`) left inside the app bundle.

## 0.9.0 (pre-release)
- First public version.
