use eframe::egui::{self, Color32, CornerRadius, Stroke, Visuals};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThemeMode {
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Info,
    Success,
    Warning,
    Error,
}

/// Color palette derived from the UI/UX Pro Max Dark Mode (OLED) design system
/// with a high-contrast Light Mode counterpart.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub mode: ThemeMode,
    pub background: Color32,
    pub sidebar: Color32,
    pub card: Color32,
    pub input_bg: Color32,
    pub secondary: Color32,
    pub secondary_hover: Color32,
    pub accent: Color32,
    pub accent_hover: Color32,
    pub on_accent: Color32,
    pub foreground: Color32,
    pub muted_fg: Color32,
    pub border: Color32,
    pub ring: Color32,
    pub destructive: Color32,
    pub warning: Color32,
    pub info: Color32,
}

impl ThemePalette {
    pub fn dark() -> Self {
        Self {
            mode: ThemeMode::Dark,
            background: Color32::from_rgb(0x0F, 0x17, 0x2A), // #0F172A
            sidebar: Color32::from_rgb(0x13, 0x1C, 0x31),    // #131C31
            card: Color32::from_rgb(0x1B, 0x23, 0x36),       // #1B2336
            input_bg: Color32::from_rgb(0x27, 0x2F, 0x42),   // #272F42
            secondary: Color32::from_rgb(0x33, 0x41, 0x55),  // #334155
            secondary_hover: Color32::from_rgb(0x3F, 0x4F, 0x66),
            accent: Color32::from_rgb(0x22, 0xC5, 0x5E), // #22C55E
            accent_hover: Color32::from_rgb(0x16, 0xA3, 0x4A),
            on_accent: Color32::from_rgb(0x0F, 0x17, 0x2A), // #0F172A
            foreground: Color32::from_rgb(0xF8, 0xFA, 0xFC), // #F8FAFC
            muted_fg: Color32::from_rgb(0x94, 0xA3, 0xB8),  // #94A3B8
            border: Color32::from_rgb(0x47, 0x55, 0x69),    // #475569
            ring: Color32::from_rgb(0xF8, 0xFA, 0xFC),      // #F8FAFC
            destructive: Color32::from_rgb(0xEF, 0x44, 0x44), // #EF4444
            warning: Color32::from_rgb(0xF5, 0x9E, 0x0B),   // #F59E0B
            info: Color32::from_rgb(0x38, 0xBD, 0xF8),      // #38BDF8
        }
    }

    pub fn light() -> Self {
        Self {
            mode: ThemeMode::Light,
            background: Color32::from_rgb(0xF8, 0xFA, 0xFC),
            sidebar: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            card: Color32::WHITE,
            input_bg: Color32::from_rgb(0xF1, 0xF5, 0xF9),
            secondary: Color32::from_rgb(0xE2, 0xE8, 0xF0),
            secondary_hover: Color32::from_rgb(0xCB, 0xD5, 0xE1),
            accent: Color32::from_rgb(0x16, 0xA3, 0x4A),
            accent_hover: Color32::from_rgb(0x15, 0x80, 0x3D),
            on_accent: Color32::WHITE,
            foreground: Color32::from_rgb(0x0F, 0x17, 0x2A),
            muted_fg: Color32::from_rgb(0x47, 0x55, 0x69),
            border: Color32::from_rgb(0xCB, 0xD5, 0xE1),
            ring: Color32::from_rgb(0x0F, 0x17, 0x2A),
            destructive: Color32::from_rgb(0xDC, 0x26, 0x26),
            warning: Color32::from_rgb(0xD9, 0x77, 0x06),
            info: Color32::from_rgb(0x02, 0x84, 0xC7),
        }
    }

    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self::dark(),
            ThemeMode::Light => Self::light(),
        }
    }

    pub fn apply(&self, ctx: &egui::Context) {
        let mut visuals = match self.mode {
            ThemeMode::Dark => Visuals::dark(),
            ThemeMode::Light => Visuals::light(),
        };

        visuals.panel_fill = self.background;
        visuals.window_fill = self.card;
        visuals.extreme_bg_color = self.input_bg;
        visuals.faint_bg_color = self.card;
        visuals.override_text_color = Some(self.foreground);
        visuals.selection.bg_fill = self.accent.gamma_multiply(0.28);
        visuals.selection.stroke = Stroke::new(1.0_f32, self.accent);

        visuals.widgets.noninteractive.bg_fill = self.card;
        visuals.widgets.noninteractive.bg_stroke =
            Stroke::new(1.0_f32, self.border.gamma_multiply(0.6));
        visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, self.foreground);
        visuals.widgets.noninteractive.corner_radius = CornerRadius::same(6);

        visuals.widgets.inactive.bg_fill = self.input_bg;
        visuals.widgets.inactive.weak_bg_fill = self.secondary;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, self.border.gamma_multiply(0.75));
        visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, self.foreground);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

        visuals.widgets.hovered.bg_fill = self.secondary_hover;
        visuals.widgets.hovered.weak_bg_fill = self.secondary_hover;
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, self.accent);
        visuals.widgets.hovered.fg_stroke = Stroke::new(1.2_f32, self.foreground);
        visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

        visuals.widgets.active.bg_fill = self.secondary;
        visuals.widgets.active.weak_bg_fill = self.secondary;
        visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, self.ring);
        visuals.widgets.active.fg_stroke = Stroke::new(1.5_f32, self.foreground);
        visuals.widgets.active.corner_radius = CornerRadius::same(6);

        visuals.widgets.open.bg_fill = self.card;
        visuals.widgets.open.weak_bg_fill = self.secondary;
        visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, self.accent);
        visuals.widgets.open.corner_radius = CornerRadius::same(6);

        ctx.set_visuals(visuals);

        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(8.0, 6.0);
        style.spacing.button_padding = egui::vec2(10.0, 5.0);
        style.spacing.interact_size.y = 28.0;
        ctx.set_style(style);
    }

    pub fn status_color(&self, kind: StatusKind) -> Color32 {
        match kind {
            StatusKind::Info => self.muted_fg,
            StatusKind::Success => self.accent,
            StatusKind::Warning => self.warning,
            StatusKind::Error => self.destructive,
        }
    }
}
