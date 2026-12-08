use eframe::egui::{self, Color32, Pos2, Rect, Stroke, Vec2};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconKind {
    ShieldLock,
    Symmetric,
    Asymmetric,
    Hash,
    Encode,
    Play,
    Unlock,
    Swap,
    FolderOpen,
    Copy,
    Save,
    Trash,
    Sparkles,
    Sun,
    Moon,
    Info,
    Check,
    Alert,
    Sign,
}

/// Draw a crisp 2px-stroke vector icon inside `rect` using `egui::Painter`.
pub fn draw_icon(painter: &egui::Painter, rect: Rect, kind: IconKind, color: Color32) {
    let c = rect.center();
    let r = rect.width().min(rect.height()) * 0.42;
    let stroke = Stroke::new(1.6_f32, color);

    match kind {
        IconKind::ShieldLock => {
            let pts = vec![
                Pos2::new(c.x, c.y - r),
                Pos2::new(c.x + r * 0.85, c.y - r * 0.6),
                Pos2::new(c.x + r * 0.75, c.y + r * 0.25),
                Pos2::new(c.x, c.y + r),
                Pos2::new(c.x - r * 0.75, c.y + r * 0.25),
                Pos2::new(c.x - r * 0.85, c.y - r * 0.6),
            ];
            painter.add(egui::Shape::closed_line(pts, stroke));
            // Inner keyhole dot
            painter.circle_filled(Pos2::new(c.x, c.y - r * 0.05), r * 0.18, color);
            painter.line_segment(
                [Pos2::new(c.x, c.y), Pos2::new(c.x, c.y + r * 0.38)],
                stroke,
            );
        }
        IconKind::Symmetric => {
            // Padlock body + shackle
            let body =
                Rect::from_center_size(Pos2::new(c.x, c.y + r * 0.2), Vec2::new(r * 1.4, r * 1.1));
            painter.rect_stroke(body, 2.0, stroke, egui::StrokeKind::Middle);
            let shackle = [
                Pos2::new(c.x - r * 0.4, c.y - r * 0.35),
                Pos2::new(c.x - r * 0.4, c.y - r * 0.8),
                Pos2::new(c.x + r * 0.4, c.y - r * 0.8),
                Pos2::new(c.x + r * 0.4, c.y - r * 0.35),
            ];
            painter.add(egui::Shape::line(shackle.to_vec(), stroke));
        }
        IconKind::Asymmetric => {
            // Key head + shaft + teeth
            let head_c = Pos2::new(c.x - r * 0.42, c.y);
            painter.circle_stroke(head_c, r * 0.42, stroke);
            painter.line_segment([Pos2::new(c.x, c.y), Pos2::new(c.x + r * 0.9, c.y)], stroke);
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.55, c.y),
                    Pos2::new(c.x + r * 0.55, c.y + r * 0.4),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.85, c.y),
                    Pos2::new(c.x + r * 0.85, c.y + r * 0.4),
                ],
                stroke,
            );
        }
        IconKind::Hash => {
            // # symbol
            let d = r * 0.35;
            let l = r * 0.82;
            painter.line_segment(
                [Pos2::new(c.x - l, c.y - d), Pos2::new(c.x + l, c.y - d)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x - l, c.y + d), Pos2::new(c.x + l, c.y + d)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x - d, c.y - l), Pos2::new(c.x - d, c.y + l)],
                stroke,
            );
            painter.line_segment(
                [Pos2::new(c.x + d, c.y - l), Pos2::new(c.x + d, c.y + l)],
                stroke,
            );
        }
        IconKind::Encode => {
            // < / >
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x - r * 0.35, c.y - r * 0.5),
                    Pos2::new(c.x - r * 0.85, c.y),
                    Pos2::new(c.x - r * 0.35, c.y + r * 0.5),
                ],
                stroke,
            ));
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x + r * 0.35, c.y - r * 0.5),
                    Pos2::new(c.x + r * 0.85, c.y),
                    Pos2::new(c.x + r * 0.35, c.y + r * 0.5),
                ],
                stroke,
            ));
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.15, c.y - r * 0.65),
                    Pos2::new(c.x - r * 0.15, c.y + r * 0.65),
                ],
                stroke,
            );
        }
        IconKind::Play => {
            let pts = vec![
                Pos2::new(c.x - r * 0.45, c.y - r * 0.65),
                Pos2::new(c.x + r * 0.7, c.y),
                Pos2::new(c.x - r * 0.45, c.y + r * 0.65),
            ];
            painter.add(egui::Shape::convex_polygon(pts, color, Stroke::NONE));
        }
        IconKind::Unlock => {
            let body =
                Rect::from_center_size(Pos2::new(c.x, c.y + r * 0.2), Vec2::new(r * 1.4, r * 1.1));
            painter.rect_stroke(body, 2.0, stroke, egui::StrokeKind::Middle);
            let shackle = [
                Pos2::new(c.x - r * 0.4, c.y - r * 0.35),
                Pos2::new(c.x - r * 0.4, c.y - r * 0.85),
                Pos2::new(c.x + r * 0.35, c.y - r * 0.85),
            ];
            painter.add(egui::Shape::line(shackle.to_vec(), stroke));
        }
        IconKind::Swap => {
            // Up/down arrows
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.38, c.y - r * 0.7),
                    Pos2::new(c.x - r * 0.38, c.y + r * 0.7),
                ],
                stroke,
            );
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x - r * 0.72, c.y - r * 0.35),
                    Pos2::new(c.x - r * 0.38, c.y - r * 0.72),
                    Pos2::new(c.x - r * 0.04, c.y - r * 0.35),
                ],
                stroke,
            ));
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.38, c.y - r * 0.7),
                    Pos2::new(c.x + r * 0.38, c.y + r * 0.7),
                ],
                stroke,
            );
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x + r * 0.04, c.y + r * 0.35),
                    Pos2::new(c.x + r * 0.38, c.y + r * 0.72),
                    Pos2::new(c.x + r * 0.72, c.y + r * 0.35),
                ],
                stroke,
            ));
        }
        IconKind::FolderOpen => {
            let pts = vec![
                Pos2::new(c.x - r * 0.85, c.y - r * 0.6),
                Pos2::new(c.x - r * 0.2, c.y - r * 0.6),
                Pos2::new(c.x, c.y - r * 0.35),
                Pos2::new(c.x + r * 0.85, c.y - r * 0.35),
                Pos2::new(c.x + r * 0.85, c.y + r * 0.65),
                Pos2::new(c.x - r * 0.85, c.y + r * 0.65),
            ];
            painter.add(egui::Shape::closed_line(pts, stroke));
        }
        IconKind::Copy => {
            let back = Rect::from_min_max(
                Pos2::new(c.x - r * 0.75, c.y - r * 0.75),
                Pos2::new(c.x + r * 0.35, c.y + r * 0.35),
            );
            let front = Rect::from_min_max(
                Pos2::new(c.x - r * 0.35, c.y - r * 0.35),
                Pos2::new(c.x + r * 0.75, c.y + r * 0.75),
            );
            painter.rect_stroke(back, 1.5, stroke, egui::StrokeKind::Middle);
            painter.rect_stroke(front, 1.5, stroke, egui::StrokeKind::Middle);
        }
        IconKind::Save => {
            let box_rect = Rect::from_center_size(c, Vec2::splat(r * 1.55));
            painter.rect_stroke(box_rect, 2.0, stroke, egui::StrokeKind::Middle);
            let top_slot = Rect::from_min_max(
                Pos2::new(c.x - r * 0.42, c.y - r * 0.77),
                Pos2::new(c.x + r * 0.42, c.y - r * 0.2),
            );
            painter.rect_stroke(top_slot, 1.0, stroke, egui::StrokeKind::Middle);
        }
        IconKind::Trash => {
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.75, c.y - r * 0.45),
                    Pos2::new(c.x + r * 0.75, c.y - r * 0.45),
                ],
                stroke,
            );
            let bin = Rect::from_min_max(
                Pos2::new(c.x - r * 0.55, c.y - r * 0.45),
                Pos2::new(c.x + r * 0.55, c.y + r * 0.75),
            );
            painter.rect_stroke(bin, 1.5, stroke, egui::StrokeKind::Middle);
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.25, c.y - r * 0.75),
                    Pos2::new(c.x + r * 0.25, c.y - r * 0.75),
                ],
                stroke,
            );
        }
        IconKind::Sparkles => {
            // 4-point star
            painter.line_segment(
                [
                    Pos2::new(c.x, c.y - r * 0.85),
                    Pos2::new(c.x, c.y + r * 0.85),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.85, c.y),
                    Pos2::new(c.x + r * 0.85, c.y),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.45, c.y - r * 0.45),
                    Pos2::new(c.x + r * 0.45, c.y + r * 0.45),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x + r * 0.45, c.y - r * 0.45),
                    Pos2::new(c.x - r * 0.45, c.y + r * 0.45),
                ],
                stroke,
            );
        }
        IconKind::Sun => {
            painter.circle_stroke(c, r * 0.42, stroke);
            for i in 0..8 {
                let angle = (i as f32) * std::f32::consts::FRAC_PI_4;
                let (sin, cos) = angle.sin_cos();
                painter.line_segment(
                    [
                        Pos2::new(c.x + cos * r * 0.65, c.y + sin * r * 0.65),
                        Pos2::new(c.x + cos * r * 0.92, c.y + sin * r * 0.92),
                    ],
                    stroke,
                );
            }
        }
        IconKind::Moon => {
            painter.circle_stroke(c, r * 0.68, stroke);
            painter.circle_filled(Pos2::new(c.x + r * 0.28, c.y - r * 0.2), r * 0.35, color);
        }
        IconKind::Info => {
            painter.circle_stroke(c, r * 0.82, stroke);
            painter.circle_filled(Pos2::new(c.x, c.y - r * 0.35), 1.3, color);
            painter.line_segment(
                [
                    Pos2::new(c.x, c.y - r * 0.05),
                    Pos2::new(c.x, c.y + r * 0.45),
                ],
                stroke,
            );
        }
        IconKind::Check => {
            painter.add(egui::Shape::line(
                vec![
                    Pos2::new(c.x - r * 0.7, c.y + r * 0.05),
                    Pos2::new(c.x - r * 0.15, c.y + r * 0.55),
                    Pos2::new(c.x + r * 0.75, c.y - r * 0.5),
                ],
                stroke,
            ));
        }
        IconKind::Alert => {
            let pts = vec![
                Pos2::new(c.x, c.y - r * 0.8),
                Pos2::new(c.x + r * 0.82, c.y + r * 0.7),
                Pos2::new(c.x - r * 0.82, c.y + r * 0.7),
            ];
            painter.add(egui::Shape::closed_line(pts, stroke));
            painter.line_segment(
                [
                    Pos2::new(c.x, c.y - r * 0.25),
                    Pos2::new(c.x, c.y + r * 0.2),
                ],
                stroke,
            );
            painter.circle_filled(Pos2::new(c.x, c.y + r * 0.44), 1.2, color);
        }
        IconKind::Sign => {
            // Pen nib diagonal
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.65, c.y + r * 0.65),
                    Pos2::new(c.x + r * 0.65, c.y - r * 0.65),
                ],
                stroke,
            );
            painter.line_segment(
                [
                    Pos2::new(c.x - r * 0.75, c.y + r * 0.75),
                    Pos2::new(c.x - r * 0.25, c.y + r * 0.65),
                ],
                stroke,
            );
        }
    }
}

/// Render a secondary or primary button with a crisp vector icon + label.
pub fn icon_button(
    ui: &mut egui::Ui,
    icon: IconKind,
    label: &str,
    bg: Color32,
    fg: Color32,
    border: Color32,
) -> egui::Response {
    let padding = egui::vec2(10.0, 5.0);
    let icon_size = 14.0;
    let gap = if label.is_empty() { 0.0 } else { 6.0 };

    let galley =
        ui.painter()
            .layout_no_wrap(label.to_owned(), egui::FontId::proportional(13.0), fg);
    let desired_size = egui::vec2(padding.x * 2.0 + icon_size + gap + galley.size().x, 28.0);

    let (rect, response) = ui.allocate_exact_size(desired_size, egui::Sense::click());
    let response = response.on_hover_cursor(egui::CursorIcon::PointingHand);

    if ui.is_rect_visible(rect) {
        let fill = if response.hovered() {
            bg.gamma_multiply(1.15)
        } else {
            bg
        };
        let stroke_col = if response.hovered() {
            fg.gamma_multiply(0.55)
        } else {
            border
        };
        ui.painter().rect_filled(rect, 6.0, fill);
        ui.painter().rect_stroke(
            rect,
            6.0,
            Stroke::new(1.0_f32, stroke_col),
            egui::StrokeKind::Middle,
        );

        let icon_rect = Rect::from_min_size(
            Pos2::new(rect.min.x + padding.x, rect.center().y - icon_size * 0.5),
            Vec2::splat(icon_size),
        );
        draw_icon(ui.painter(), icon_rect, icon, fg);

        if !label.is_empty() {
            let text_pos = Pos2::new(
                icon_rect.max.x + gap,
                rect.center().y - galley.size().y * 0.5,
            );
            ui.painter().galley(text_pos, galley, fg);
        }
    }

    response
}
