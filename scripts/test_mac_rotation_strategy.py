# SPDX-License-Identifier: GPL-3.0-or-later
"""Static integration checks for the macOS rotation compatibility wiring.
The Android sources have no host-side Java test harness; these checks protect
important cross-file policy connections without requiring a device or SDK.
"""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "app/src/dev/idroid/panel"


def source(name):
    return (SRC / name).read_text(encoding="utf-8")


class MacRotationStrategyTest(unittest.TestCase):
    def test_existing_mac_strategy_remains_the_default(self):
        prefs = source("MacDesktopPrefs.java")
        self.assertIn("MACOS(R.string.settings_mac_rotation_macos)", prefs)
        self.assertIn("getString(KEY_ROTATION_STRATEGY, MACOS.name())", prefs)
        self.assertIn("catch (IllegalArgumentException ignored)", prefs)

    def test_compatibility_mode_is_off_by_default_and_gates_strategy(self):
        prefs = source("MacDesktopPrefs.java")
        self.assertIn("getBoolean(KEY_ROTATION_COMPATIBILITY_ENABLED, false)", prefs)
        self.assertIn("if (!rotationCompatibilityEnabled(c)) return MACOS;", prefs)
        self.assertIn("return saved(c);", prefs)

    def test_compose_hides_strategy_choices_until_compatibility_is_enabled(self):
        page = source("DisplayActivity.kt")
        self.assertIn("if (compatibilityEnabled) {", page)
        self.assertIn("getString(R.string.settings_mac_rotation_strategy)", page)
        self.assertIn("add(ChoiceItem(", page)

    def test_apple_tv_scheme_requires_impact_confirmation_in_both_entry_paths(self):
        page = source("DisplayActivity.kt")
        self.assertGreaterEqual(page.count("confirmAppleTvImpact(overlay)"), 2)
        self.assertIn("MacDesktopPrefs.RotationStrategy.saved(c) == MacDesktopPrefs.RotationStrategy.APPLE_TV", page)
        self.assertIn("settings_mac_rotation_apple_tv_impact_message", page)
        self.assertIn("AlertButton(getString(android.R.string.cancel))", page)

    def test_new_guest_geometry_ignores_legacy_portrait_preference(self):
        device = source("Device.java")
        self.assertRegex(
            device,
            re.compile(
                r"boolean portrait = strategy == MacDesktopPrefs\.RotationStrategy\.MACOS\s*"
                r"&& external == null && MacOrientation\.current\(c\) == MacOrientation\.PORTRAIT;"
            ),
        )

    def test_host_orientation_has_distinct_vision_and_apple_tv_policies(self):
        activity = source("MainActivity.java")
        self.assertIn(
            "strategy == MacDesktopPrefs.RotationStrategy.VISION_PRO) {\n"
            "            requested = android.content.pm.ActivityInfo.SCREEN_ORIENTATION_FULL_SENSOR;",
            activity,
        )
        self.assertIn(
            "strategy == MacDesktopPrefs.RotationStrategy.APPLE_TV) {\n"
            "            requested = android.content.pm.ActivityInfo.SCREEN_ORIENTATION_USER;",
            activity,
        )

    def test_apple_tv_routes_by_saved_display_id_without_fallback_to_another_display(self):
        external = source("ExternalDisplay.java")
        self.assertIn("d.getDisplayId() == targetDisplayId", external)
        self.assertRegex(
            external,
            re.compile(
                r"if \(strategy == MacDesktopPrefs\.RotationStrategy\.APPLE_TV\)\s*"
                r"return pickMacTargetDisplay\(activity, activityId\);"
            ),
        )
        self.assertIn(
            "if (MacDesktopPrefs.targetDisplayId(c) >= 0 || id == Display.DEFAULT_DISPLAY)",
            external,
        )

    def test_compose_page_allows_target_selection_and_warns_for_external_mode(self):
        page = source("DisplayActivity.kt")
        external = source("ExternalDisplay.java")
        self.assertIn("ExternalDisplay.presentationDisplays(c)", page)
        self.assertIn("MacDesktopPrefs.setTargetDisplayId(c, displayId)", page)
        self.assertIn("if (externalDisplayMode) add(RowItem(", page)
        self.assertIn("getString(R.string.settings_mac_rotation_external_warning)", page)
        self.assertIn("enabled = !orientationManaged", page)
        self.assertIn("enabled = elsewhere == null && !targetControlsResolution", page)
        self.assertIn("static List<Display> presentationDisplays(Context c)", external)

    def test_rotation_preferences_are_counted_as_boot_pending(self):
        booted = source("BootedSettings.java")
        self.assertIn('now.put("rotationCompatibility",', booted)
        self.assertIn('now.put("rotationStrategy",', booted)
        self.assertIn('now.put("rotationTarget",', booted)

    def test_requested_simplified_chinese_help_text_is_exact(self):
        strings = (ROOT / "app/res/values-zh/strings.xml").read_text(encoding="utf-8")
        self.assertIn(
            '<string name="settings_mac_rotation_compatibility_mode">显示方向兼容模式</string>', strings
        )
        self.assertIn(
            '<string name="settings_mac_rotation_strategy_detail">'
            "用于解决部分设备的旋转兼容问题，可在此切换显示策略。"
            "</string>",
            strings,
        )
        self.assertIn("guest 画面会路由到所选外屏", strings)
        self.assertIn("不会自动改投其他屏幕", strings)


if __name__ == "__main__":
    unittest.main()
