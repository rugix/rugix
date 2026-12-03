//! Styling of terminal text.
//!
//! Styles are [`anstyle::Style`] values, re-exported here with their colors and effects.
//! [`Styled`] attaches a style to a widget or status segment.

pub use anstyle::AnsiColor;
pub use anstyle::Color;
pub use anstyle::Effects;
pub use anstyle::Style;

/// Value drawn with a style.
#[derive(Debug, Clone)]
pub struct Styled<T> {
    /// Style.
    pub style: Style,
    /// Value.
    pub value: T,
}

impl<T> Styled<T> {
    /// Draw `value` with `style`.
    pub fn new(value: T, style: Style) -> Self {
        Self { style, value }
    }
}

/// Style equivalent to applying `base` and then `other`.
pub(crate) fn combine(base: Style, other: Style) -> Style {
    Style::new()
        .fg_color(other.get_fg_color().or(base.get_fg_color()))
        .bg_color(other.get_bg_color().or(base.get_bg_color()))
        .effects(base.get_effects() | other.get_effects())
}

#[cfg(test)]
mod tests {
    use super::AnsiColor;
    use super::Effects;
    use super::Style;
    use super::combine;

    /// Verifies that combined styles take the later colors and keep all effects.
    #[test]
    fn combine_overrides_colors_and_merges_effects() {
        let base = AnsiColor::Red.on(AnsiColor::Black).effects(Effects::BOLD);
        let other = Style::new()
            .fg_color(Some(AnsiColor::Blue.into()))
            .effects(Effects::UNDERLINE);
        assert_eq!(
            combine(base, other),
            AnsiColor::Blue
                .on(AnsiColor::Black)
                .effects(Effects::BOLD | Effects::UNDERLINE)
        );
    }
}
