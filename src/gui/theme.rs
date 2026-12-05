//! Colours and small drawing helpers shared by the window's parts.

use super::*;

pub(super) const BG: Color32 = Color32::from_rgb(0x12, 0x16, 0x1c);

pub(super) const PANEL: Color32 = Color32::from_rgb(0x19, 0x1f, 0x27);

pub(super) const CARD: Color32 = Color32::from_rgb(0x20, 0x27, 0x31);

pub(super) const CARD_HI: Color32 = Color32::from_rgb(0x27, 0x30, 0x3c);

pub(super) const BORDER: Color32 = Color32::from_rgb(0x2f, 0x39, 0x46);

pub(super) const TEXT: Color32 = Color32::from_rgb(0xdc, 0xe3, 0xea);

pub(super) const MUTED: Color32 = Color32::from_rgb(0x8b, 0x98, 0xa8);

pub(super) const ACCENT: Color32 = Color32::from_rgb(0x3d, 0xa5, 0x8a);

pub(super) const OK: Color32 = Color32::from_rgb(0x4c, 0xb8, 0x6b);

pub(super) const WARN: Color32 = Color32::from_rgb(0xe0, 0x9b, 0x2d);

pub(super) fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => Color32::from_rgb(0xe0, 0x3e, 0x52),
        Severity::High => Color32::from_rgb(0xf0, 0x7a, 0x3a),
        Severity::Medium => Color32::from_rgb(0xe4, 0xc0, 0x3c),
        Severity::Low => Color32::from_rgb(0x4a, 0x9a, 0xd4),
        Severity::Info => Color32::from_rgb(0x8b, 0x98, 0xa8),
    }
}

pub(super) fn section(ui: &mut egui::Ui, title: &str) {
    ui.label(RichText::new(title.to_uppercase()).small().strong().color(ACCENT));
    ui.add_space(2.0);
}

pub(super) fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::new()
        .fill(color.linear_multiply(0.18))
        .stroke(Stroke::new(1.0, color))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::symmetric(10, 3))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(color).strong());
        });
}

/// A simple shield drawn with shapes (no image file).
pub(super) fn shield(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(40.0, 44.0), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let pts = vec![
        egui::pos2(c.x, rect.top() + 2.0),
        egui::pos2(rect.right() - 3.0, rect.top() + 9.0),
        egui::pos2(rect.right() - 5.0, c.y + 6.0),
        egui::pos2(c.x, rect.bottom() - 2.0),
        egui::pos2(rect.left() + 5.0, c.y + 6.0),
        egui::pos2(rect.left() + 3.0, rect.top() + 9.0),
    ];
    p.add(egui::Shape::convex_polygon(pts, ACCENT.linear_multiply(0.35), Stroke::new(2.0, ACCENT)));
    p.circle_stroke(egui::pos2(c.x - 2.0, c.y - 2.0), 7.0, Stroke::new(2.5, Color32::WHITE));
    p.line_segment(
        [egui::pos2(c.x + 3.0, c.y + 3.0), egui::pos2(c.x + 9.0, c.y + 9.0)],
        Stroke::new(3.0, Color32::WHITE),
    );
}
