//! Utilities for printing JSON output to stdout.
//!
//! When stdout is a terminal, JSON is pretty-printed, with colors if the terminal
//! supports them. Otherwise, compact JSON is emitted. Both list the fields of a value in
//! the same order.

use std::io::Write;
use std::io::{self};

use console::Term;
use serde::Serialize;
use serde_json::ser::Formatter;
use serde_json::ser::PrettyFormatter;

use crate::style::AnsiColor;
use crate::style::Style;

/// Write a serializable value as JSON to stdout.
///
/// When `compact` is `false` and stdout is a terminal, the output is pretty-printed.
/// Otherwise, compact JSON is emitted.
pub fn print_json(value: &impl Serialize, compact: bool) -> io::Result<()> {
    let mut stdout = io::stdout().lock();
    let term = Term::stdout();
    let features = term.features();
    let result = if compact || !features.is_attended() {
        serde_json::to_writer(&mut stdout, value)
    } else if features.colors_supported() {
        let formatter = ColorFormatter::new();
        value.serialize(&mut serde_json::Serializer::with_formatter(
            &mut stdout,
            formatter,
        ))
    } else {
        serde_json::to_writer_pretty(&mut stdout, value)
    };
    result.map_err(io::Error::other)?;
    stdout.write_all(b"\n")?;
    stdout.flush()
}

/// Style of object keys.
const KEY_STYLE: Style = Style::new()
    .fg_color(Some(anstyle::Color::Ansi(AnsiColor::Cyan)))
    .bold();
/// Style of string values.
const STRING_STYLE: Style = Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Green)));
/// Style of numbers.
const NUMBER_STYLE: Style = Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Yellow)));
/// Style of booleans.
const BOOL_STYLE: Style = Style::new().fg_color(Some(anstyle::Color::Ansi(AnsiColor::Magenta)));
/// Style of `null`.
const NULL_STYLE: Style = Style::new()
    .fg_color(Some(anstyle::Color::Ansi(AnsiColor::BrightBlack)))
    .bold();

/// Formatter that pretty-prints JSON with colors.
struct ColorFormatter {
    pretty: PrettyFormatter<'static>,
    /// Whether the formatter is writing an object key.
    in_key: bool,
}

impl ColorFormatter {
    fn new() -> Self {
        Self {
            pretty: PrettyFormatter::new(),
            in_key: false,
        }
    }
}

/// Write the token that `write` writes with `style`.
fn styled<W: ?Sized + Write>(
    writer: &mut W,
    style: Style,
    write: impl FnOnce(&mut W) -> io::Result<()>,
) -> io::Result<()> {
    write!(writer, "{}", style.render())?;
    write(writer)?;
    write!(writer, "{}", style.render_reset())
}

/// Implement number methods of [`Formatter`] with [`NUMBER_STYLE`].
macro_rules! styled_numbers {
    ($($method:ident: $ty:ty),*) => {
        $(
            fn $method<W: ?Sized + Write>(&mut self, writer: &mut W, value: $ty) -> io::Result<()> {
                styled(writer, NUMBER_STYLE, |writer| self.pretty.$method(writer, value))
            }
        )*
    };
}

/// Delegate methods of [`Formatter`] to the [`PrettyFormatter`].
macro_rules! pretty {
    ($($method:ident $(($arg:ident: $ty:ty))?),*) => {
        $(
            fn $method<W: ?Sized + Write>(&mut self, writer: &mut W $(, $arg: $ty)?) -> io::Result<()> {
                self.pretty.$method(writer $(, $arg)?)
            }
        )*
    };
}

impl Formatter for ColorFormatter {
    styled_numbers!(
        write_i8: i8, write_i16: i16, write_i32: i32, write_i64: i64, write_i128: i128,
        write_u8: u8, write_u16: u16, write_u32: u32, write_u64: u64, write_u128: u128,
        write_f32: f32, write_f64: f64, write_number_str: &str
    );

    pretty!(
        begin_array,
        end_array,
        begin_array_value(first: bool),
        end_array_value,
        begin_object,
        end_object,
        begin_object_value,
        end_object_value
    );

    fn write_null<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        styled(writer, NULL_STYLE, |writer| self.pretty.write_null(writer))
    }

    fn write_bool<W: ?Sized + Write>(&mut self, writer: &mut W, value: bool) -> io::Result<()> {
        styled(writer, BOOL_STYLE, |writer| {
            self.pretty.write_bool(writer, value)
        })
    }

    fn begin_string<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        let style = if self.in_key { KEY_STYLE } else { STRING_STYLE };
        write!(writer, "{}", style.render())?;
        self.pretty.begin_string(writer)
    }

    fn end_string<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.pretty.end_string(writer)?;
        write!(writer, "{}", anstyle::Reset.render())
    }

    fn begin_object_key<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        first: bool,
    ) -> io::Result<()> {
        self.in_key = true;
        self.pretty.begin_object_key(writer, first)
    }

    fn end_object_key<W: ?Sized + Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.in_key = false;
        self.pretty.end_object_key(writer)
    }
}

#[cfg(test)]
mod tests {
    use serde::Serialize;

    use super::ColorFormatter;

    #[derive(Serialize)]
    struct Output {
        zebra: u32,
        apple: Option<&'static str>,
        nested: Vec<bool>,
    }

    /// Verifies that colored output keeps the field order and matches the plain pretty
    /// output once the styles are removed.
    #[test]
    fn colored_output_keeps_the_field_order() {
        let value = Output {
            zebra: 1,
            apple: Some("a\"b"),
            nested: vec![true, false],
        };
        let mut colored = Vec::new();
        value
            .serialize(&mut serde_json::Serializer::with_formatter(
                &mut colored,
                ColorFormatter::new(),
            ))
            .unwrap();
        let plain = console::strip_ansi_codes(std::str::from_utf8(&colored).unwrap()).into_owned();
        assert_eq!(plain, serde_json::to_string_pretty(&value).unwrap());
    }
}
