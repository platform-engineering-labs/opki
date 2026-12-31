//! What a command says: text for a person, or JSON for a program.
//!
//! There are three ways it is said, as `ops` says things:
//!
//! - **To a person at a terminal:** laid out to be read. Marks and color say
//!   what happened, tables have no borders, and what is being done is shown
//!   as it is done.
//! - **To a pipe or a file:** plain, as it has always been. What reads it
//!   does not have what it reads changed under it.
//! - **With `--json`:** one JSON value.
//!
//! Color never says a thing alone: each state has a word or a mark too, so
//! that it is read where `NO_COLOR` is set.

use lipgloss::Style;
use std::{
    future::Future,
    io::IsTerminal,
    time::{Duration, Instant},
};

/// Where what a command says goes, and how.
#[derive(Clone, Copy)]
pub struct Out {
    json: bool,
    /// A person is reading standard output at a terminal.
    rich: bool,
    /// A person is reading standard error at a terminal.
    rich_err: bool,
    color: bool,
    /// Whether the terminal takes marks that are not ASCII.
    unicode: bool,
}

/// The marks a command says with, each with what stands for it in ASCII.
#[derive(Clone, Copy)]
pub enum Mark {
    /// A step that finished, or a signature that holds.
    Ok,
    /// An error, or a signature that does not hold.
    Failed,
    /// A record that is written, and one that is deleted.
    Add,
    Remove,
    /// Something to know.
    Other,
}

/// How long a line of text is as it is seen: what styles it is not counted.
pub fn width(text: &str) -> usize {
    let mut count = 0;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // an escape sequence, up to the letter that ends it
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            count += 1;
        }
    }
    count
}

/// `text`, with spaces after it to `to` as it is seen.
pub fn pad(text: &str, to: usize) -> String {
    format!("{text}{}", " ".repeat(to.saturating_sub(width(text))))
}

/// Whether the terminal takes marks that are not ASCII: unless its locale
/// says it does not. One that says nothing is taken to.
fn takes_unicode() -> bool {
    let said = ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .filter_map(|name| std::env::var(name).ok())
        .find(|value| !value.is_empty());
    match said {
        Some(locale) => {
            let locale = locale.to_lowercase();
            locale.contains("utf-8") || locale.contains("utf8")
        }
        None => true,
    }
}

impl Out {
    pub fn new(json: bool) -> Out {
        Out {
            json,
            rich: !json && std::io::stdout().is_terminal(),
            rich_err: !json && std::io::stderr().is_terminal(),
            color: std::env::var_os("NO_COLOR").is_none(),
            unicode: takes_unicode(),
        }
    }

    /// One that says things as it is told to, whatever it is run at.
    #[cfg(test)]
    pub fn of(rich: bool, color: bool, unicode: bool) -> Out {
        Out {
            json: false,
            rich,
            rich_err: rich,
            color,
            unicode,
        }
    }

    /// This, for what is said on standard error: styled as standard error
    /// is read, whatever standard output is.
    pub fn for_err(&self) -> Out {
        Out {
            rich: self.rich_err,
            ..*self
        }
    }

    /// Whether a person is reading standard output at a terminal, and it is
    /// laid out for one.
    pub fn is_rich(&self) -> bool {
        self.rich
    }

    /// Say what a command found or did: `value` to a program, and what
    /// `text` gives to a person, which ends its own lines.
    pub fn say(&self, value: serde_json::Value, text: impl FnOnce(&Out) -> String) {
        if self.json {
            pelz::cli::Output::new(true).print(value, String::new);
        } else {
            print!("{}", text(self));
        }
    }

    /// Say that a command failed, and why, on standard error. To a person
    /// it is a headline and what follows it; to a pipe and to a program it
    /// is as it has always been.
    pub fn failed(&self, error: &dyn std::fmt::Display) {
        if self.json || !self.rich_err {
            pelz::cli::Output::new(self.json).error(error, None);
        } else {
            eprintln!(
                "{}",
                self.message(Mark::Failed, "error", &error.to_string())
            );
        }
    }

    /// Ask a yes or no question. At a terminal it is asked as the rest is
    /// said; with nobody to answer it is an error, and neither answer is
    /// assumed.
    pub fn confirm(&self, question: &str) -> crate::cli::CliResult<bool> {
        if !(std::io::stdin().is_terminal() && self.rich_err) {
            return Ok(pelz::cli::confirm(question)?);
        }
        let colorful = dialoguer::theme::ColorfulTheme::default();
        let plain = dialoguer::theme::SimpleTheme;
        let theme: &dyn dialoguer::theme::Theme = match self.color {
            true => &colorful,
            false => &plain,
        };
        Ok(dialoguer::Confirm::with_theme(theme)
            .with_prompt(question)
            .default(false)
            .interact()?)
    }

    /// Do `work`, and show that it is being done: to a person a spinner
    /// with `what` beside it, which gives way to a line that says it was
    /// done and how long it took. Where it fails, the spinner goes and the
    /// error is what is said. Otherwise nothing is shown.
    pub async fn doing<T, E>(
        &self,
        what: &str,
        work: impl Future<Output = Result<T, E>>,
    ) -> Result<T, E> {
        if !self.rich_err {
            return work.await;
        }
        let to_err = self.for_err();
        let bar = indicatif::ProgressBar::new_spinner();
        let mut style = indicatif::ProgressStyle::with_template(match self.color {
            true => "{spinner:.cyan} {msg}",
            false => "{spinner} {msg}",
        })
        .unwrap_or_else(|_| indicatif::ProgressStyle::default_spinner());
        if !self.unicode {
            style = style.tick_chars("|/-\\ ");
        }
        bar.set_style(style);
        bar.set_message(what.to_string());
        bar.enable_steady_tick(Duration::from_millis(90));
        let since = Instant::now();
        let done = work.await;
        bar.finish_and_clear();
        if done.is_ok() {
            eprintln!(
                "{} {}  {}",
                to_err.mark(Mark::Ok),
                pad(what, 52),
                to_err.faint(&format!("{:.1}s", since.elapsed().as_secs_f64()))
            );
        }
        done
    }

    /// Names and what each is, a row each, the names faint: for a person.
    pub fn fields(&self, rows: Vec<(&str, String)>) -> String {
        self.table(
            &["", ""],
            rows.into_iter()
                .map(|(name, value)| vec![self.faint(name), value])
                .collect(),
        )
    }

    /// A message of some weight, as it is said on standard error to a
    /// person: the headline, and under it what there is more to say.
    fn message(&self, mark: Mark, kind: &str, text: &str) -> String {
        let to_err = self.for_err();
        let colored = |text: &str| match mark {
            Mark::Failed => to_err.bad(text),
            _ => to_err.accent(text),
        };
        // "what went wrong: why, and what to do" is a headline and the rest
        let (headline, rest) = match text.split_once(": ") {
            Some((headline, rest)) if headline.len() <= 72 && !rest.is_empty() => {
                (headline, Some(rest))
            }
            _ => (text, None),
        };
        let mut said = format!("{} {} {headline}", to_err.mark(mark), colored(kind));
        if let Some(rest) = rest {
            for line in wrapped(rest, 76) {
                said.push_str(&format!("\n    {line}"));
            }
        }
        said
    }

    /// A mark, as the terminal takes it, in its color.
    pub fn mark(&self, mark: Mark) -> String {
        let (unicode, ascii) = match mark {
            Mark::Ok => ("✓", "ok"),
            Mark::Failed => ("✗", "x"),
            Mark::Add => ("+", "+"),
            Mark::Remove => ("−", "-"),
            Mark::Other => ("○", "o"),
        };
        let text = if self.unicode { unicode } else { ascii };
        match mark {
            Mark::Ok | Mark::Add => self.good(text),
            Mark::Failed | Mark::Remove => self.bad(text),
            Mark::Other => self.accent(text),
        }
    }

    fn style(&self, style: Style, text: &str) -> String {
        match self.rich && self.color {
            true => style.render(text),
            false => text.to_string(),
        }
    }

    /// What names something.
    pub fn name(&self, text: &str) -> String {
        self.style(Style::new().bold(), text)
    }

    /// What is of less weight.
    pub fn faint(&self, text: &str) -> String {
        self.style(Style::new().faint(), text)
    }

    /// What was added or is well.
    pub fn good(&self, text: &str) -> String {
        self.style(Style::new().foreground("2"), text)
    }

    /// What was removed or is wrong.
    pub fn bad(&self, text: &str) -> String {
        self.style(Style::new().foreground("1").bold(), text)
    }

    /// What is to be noticed.
    pub fn note(&self, text: &str) -> String {
        self.style(Style::new().foreground("3"), text)
    }

    /// What is new, or is a version to move to.
    pub fn accent(&self, text: &str) -> String {
        self.style(Style::new().foreground("6"), text)
    }

    /// Rows under headers. Nothing for no rows.
    ///
    /// To a person: two spaces in, three between columns, the headers in
    /// capitals and faint, and no borders. A table whose headers are all
    /// empty has no line of them. A cell of more than one line takes as
    /// many lines of its row. To a pipe: the headers as they are and two
    /// spaces between columns, as it has always been.
    pub fn table(&self, headers: &[&str], rows: Vec<Vec<String>>) -> String {
        if rows.is_empty() {
            return String::new();
        }
        let (indent, gap) = match self.rich {
            true => ("  ", "   "),
            false => ("", "  "),
        };
        let headers: Vec<String> = headers
            .iter()
            .map(|header| match self.rich {
                true => header.to_uppercase(),
                false => header.to_string(),
            })
            .collect();
        let mut widths: Vec<usize> = headers.iter().map(|header| width(header)).collect();
        for row in &rows {
            for (at, cell) in row.iter().enumerate() {
                let widest = cell.lines().map(width).max().unwrap_or(0);
                match widths.get_mut(at) {
                    Some(width) => *width = (*width).max(widest),
                    None => widths.push(widest),
                }
            }
        }
        let line = |cells: Vec<&str>| -> String {
            let padded: Vec<String> = cells
                .iter()
                .zip(&widths)
                .map(|(cell, width)| pad(cell, *width))
                .collect();
            format!("{indent}{}", padded.join(gap))
                .trim_end()
                .to_string()
        };
        let mut lines = Vec::new();
        if !self.rich || headers.iter().any(|header| !header.is_empty()) {
            let said = line(headers.iter().map(String::as_str).collect());
            lines.push(match self.rich {
                true => self.faint(&said),
                false => said,
            });
        }
        for row in &rows {
            let height = row
                .iter()
                .map(|cell| cell.lines().count())
                .max()
                .unwrap_or(1);
            for at in 0..height.max(1) {
                lines.push(line(
                    row.iter()
                        .map(|cell| cell.lines().nth(at).unwrap_or(""))
                        .collect(),
                ));
            }
        }
        lines.join("\n")
    }
}

/// Text as lines of at most `width` characters, broken between words.
pub fn wrapped(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::{Mark, Out, pad, width, wrapped};

    #[test]
    fn a_table_is_plain_to_a_pipe_and_laid_out_for_a_person() {
        let rows = || {
            vec![
                vec!["root".to_string(), "main".to_string()],
                vec!["issuer".to_string(), "issuer-2026".to_string()],
            ]
        };
        assert_eq!(
            Out::of(false, false, false).table(&["role", "name"], rows()),
            "role    name\nroot    main\nissuer  issuer-2026"
        );
        let person = Out::of(true, false, true);
        assert_eq!(
            person.table(&["role", "name"], rows()),
            "  ROLE     NAME\n  root     main\n  issuer   issuer-2026"
        );
        // names and what each is have no line of headers
        assert_eq!(
            person.fields(vec![("key id", "ab".into()), ("name", "main".into())]),
            "  key id   ab\n  name     main"
        );
        assert_eq!(person.table(&["x"], Vec::new()), "");
    }

    #[test]
    fn what_styles_text_is_not_counted_in_its_width() {
        let colored = Out::of(true, true, true);
        let name = colored.name("main");
        assert_ne!(name, "main");
        assert_eq!(width(&name), 4);
        assert_eq!(width(&pad(&name, 6)), 6);
        // with no color, nothing styles it: the layout is the same
        assert_eq!(Out::of(true, false, true).name("main"), "main");
        // and to a pipe nothing is styled whatever is asked
        assert_eq!(Out::of(false, true, true).bad("x"), "x");
    }

    #[test]
    fn a_mark_has_a_word_where_the_terminal_takes_only_ascii() {
        let plain = Out::of(true, false, false);
        assert_eq!(plain.mark(Mark::Ok), "ok");
        assert_eq!(plain.mark(Mark::Remove), "-");
        let marks = Out::of(true, false, true);
        assert_eq!(marks.mark(Mark::Ok), "✓");
        assert_eq!(marks.mark(Mark::Failed), "✗");
    }

    #[test]
    fn an_error_is_a_headline_and_what_follows_it() {
        let person = Out::of(true, false, true);
        assert_eq!(
            person.message(
                Mark::Failed,
                "error",
                "no DNS backend: set dns.backend in opki.pkl"
            ),
            "✗ error no DNS backend\n    set dns.backend in opki.pkl"
        );
        assert_eq!(
            person.message(Mark::Failed, "error", "nothing was revoked"),
            "✗ error nothing was revoked"
        );
        let long = format!("it failed: {}", "word ".repeat(30));
        let said = person.message(Mark::Failed, "error", &long);
        assert!(said.lines().count() > 2, "{said}");
        assert!(
            said.lines().all(|line| line.chars().count() <= 80),
            "{said}"
        );
        assert_eq!(wrapped("a b c", 3), ["a b", "c"]);
    }
}
