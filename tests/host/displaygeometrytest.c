// SPDX-License-Identifier: GPL-3.0-or-later
// aarch64-linux-android29-clang -O2 -static -ffunction-sections -fdata-sections \
//   -Wl,--gc-sections tests/host/displaygeometrytest.c -o displaygeometrytest
#include "../../app/jni/display.c"
#include <assert.h>
#include <stdio.h>

static void check(int turns, ARect panel, ARect source, ARect dest) {
  g_transform = transform_for_quarter_turns(turns);
  g_left = panel.left;
  g_top = panel.top;
  g_width = panel.right - panel.left;
  g_height = panel.bottom - panel.top;
  struct Look look;
  look_now(&look);
  assert(look.visible && look.placed && look.transform == g_transform);
  assert(!memcmp(&look.source, &source, sizeof source));
  assert(!memcmp(&look.dest, &dest, sizeof dest));
}

int main(void) {
  g_on_screen = 1;
  g_alpha = 1.0f;
  g_frame_width = 800;
  g_frame_height = 1200;
  // A quarter of the width and a sixth of the height fall outside the view.
  ARect panel = {-200, -200, 600, 1000}, dest = {0, 0, 600, 1000};
  check(0, panel, (ARect){200, 200, 800, 1200}, dest);
  check(2, panel, (ARect){0, 0, 600, 1000}, dest);
  panel = (ARect){-300, -150, 900, 750};
  dest = (ARect){0, 0, 900, 750};
  check(1, panel, (ARect){0, 300, 667, 1200}, dest);
  check(3, panel, (ARect){133, 0, 800, 900}, dest);
  // Zoom about a point off centre, then pinch back to fit.
  check(0, (ARect){-291, 45, 1371, 2537}, (ARect){140, 0, 800, 1200}, (ARect){0, 45, 1371, 2537});
  panel = (ARect){0, 383, 1080, 2027};
  check(0, panel, (ARect){0, 0, 800, 1200}, panel);
  // Rounding must leave a nonempty source even for a one-pixel sliver.
  check(0, (ARect){-1999, 0, 1, 3000}, (ARect){799, 0, 800, 1200}, (ARect){0, 0, 1, 3000});
  g_left = -g_width;
  struct Look hidden;
  look_now(&hidden);
  assert(!hidden.placed && !hidden.visible);
  // Hiding the GPU layer (kDisplayFrame id=0) must hide the hardware cursor overlay too.
  struct Layer dummy_layer = {0};
  g_layer = &dummy_layer;
  g_cursor_control = (ASurfaceControl*)&dummy_layer;
  g_shown = 1;
  g_on_screen = 1;
  g_alpha = 1.0f;
  g_left = 0;
  g_top = 0;
  g_width = 800;
  g_height = 1200;
  g_cursor_visible = 1;
  g_cursor_panel_w = 800;
  g_cursor_panel_h = 1200;
  g_cursor_x = 100;
  g_cursor_y = 200;
  g_cursor_w = 32;
  g_cursor_h = 32;
  g_cursor_img_w = 32;
  g_cursor_img_h = 32;
  g_hidden = 0;
  struct Look shown_with_cursor;
  look_now(&shown_with_cursor);
  assert(shown_with_cursor.visible && shown_with_cursor.cursor.shown);
  assert(!memcmp(&shown_with_cursor.cursor.source, &(ARect){0, 0, 32, 32}, sizeof(ARect)));
  assert(!memcmp(&shown_with_cursor.cursor.dest, &(ARect){100, 200, 132, 232}, sizeof(ARect)));
  g_hidden = 1;
  struct Look hidden_with_cursor;
  look_now(&hidden_with_cursor);
  assert(!hidden_with_cursor.visible && !hidden_with_cursor.cursor.shown);
  struct CursorLook cursor_only;
  cursor_look(&cursor_only);
  assert(!cursor_only.shown);
  g_hidden = 0;
  look_now(&shown_with_cursor);
  assert(shown_with_cursor.visible && shown_with_cursor.cursor.shown);
  g_layer = NULL;
  g_cursor_control = NULL;
  puts("display geometry OK");
}
