//! Shared loading and activity indicators, using native styled spans.

use super::{palette::blend, shimmer::light_band};
use opentui::prelude::*;
use std::time::Duration;

const DOT_PERIOD_MS: u128 = 2000;
const BLINK_HALF_MS: u128 = 600;
const LOADING_FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub(crate) fn loading_glyph(elapsed: Duration, motion: bool) -> &'static str {
    if !motion {
        return "◌";
    }
    let frame = (elapsed.as_millis() / 100) % LOADING_FRAMES.len() as u128;
    LOADING_FRAMES[frame as usize]
}

pub(crate) fn activity_dot(
    elapsed: Duration,
    pulse_elapsed: Duration,
    truecolor: bool,
    colors: Option<(Color, Color)>,
) -> Span<'static> {
    if truecolor {
        // The reference uses a two-second sweep across a single bullet,
        // with ten columns of travel padding on either side.
        let sweep = (pulse_elapsed.as_millis() % DOT_PERIOD_MS) as f64 / 2000.0;
        let center = (21.0 * sweep).floor();
        let intensity = light_band((center - 10.0).abs() / 5.0);
        let (fg, bg) = colors.unwrap_or((Color::rgb(128, 128, 128), Color::rgb(255, 255, 255)));
        Span::styled("• ", Style::new().fg(blend(bg, fg, 0.9 * intensity)).bold())
    } else if (elapsed.as_millis() / BLINK_HALF_MS).is_multiple_of(2) {
        Span::raw("• ")
    } else {
        Span::styled("◦ ", Style::new().dim())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loading_spinner_cycles_at_100_ms_and_respects_reduced_motion() {
        for (index, frame) in LOADING_FRAMES.iter().enumerate() {
            assert_eq!(
                loading_glyph(Duration::from_millis(index as u64 * 100), true),
                *frame
            );
        }
        assert_eq!(loading_glyph(Duration::from_secs(1), true), "⠋");
        assert_eq!(loading_glyph(Duration::from_secs(1), false), "◌");
    }
}
