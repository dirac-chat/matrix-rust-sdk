// Changed for Dirac: see the history of the `dirac` branch of dirac-chat/matrix-rust-sdk.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for that specific language governing permissions and
// limitations under the License.

//! What is parsed of the HTML that messages bring.

use ruma::events::room::message::{
    EmoteMessageEventContent, MessageType, NoticeMessageEventContent, TextMessageEventContent,
};

/// The most tags, opening and closing, that are parsed. An element is never
/// nested deeper than there are tags.
const MAX_TAGS: usize = 2_000;

/// The most elements a parser may have to open again, counted as
/// [`is_parsable`] does.
const MAX_REOPENED: usize = 30_000;

/// The elements a parser opens again by itself where the text goes on after
/// their parent was closed before them.
const FORMATTING: [&str; 14] = [
    "a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u",
];

/// Whether HTML is small enough in what it builds to be parsed at all. The
/// size of a message bounds neither the depth nor the number of elements
/// that a parser makes of it; this does, in one pass over the text.
///
/// It only ever counts too much: every `<` is taken for a tag, and every
/// formatting element for one that is still open. Which closing tags count
/// for nothing is for a parser to know.
///
/// Whoever reads a formatted body asks this first, and goes by the plain body
/// when the answer is no.
pub fn is_parsable(html: &str) -> bool {
    let mut formatting = 0;
    let mut reopened = 0;

    for (tags, tag) in html.split('<').skip(1).enumerate() {
        // Every tag may open all those again that came before it.
        reopened += formatting;
        if tags >= MAX_TAGS || reopened > MAX_REOPENED {
            return false;
        }

        let name = tag.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or_default();
        if FORMATTING.iter().any(|element| element.eq_ignore_ascii_case(name)) {
            formatting += 1;
        }
    }

    true
}

/// Drop the HTML of a message that is not to be parsed, which leaves its plain
/// body. To be called before the message is sanitized, which parses it.
pub(crate) fn keep_parsable(msgtype: &mut MessageType) {
    if let MessageType::Emote(EmoteMessageEventContent { formatted, .. })
    | MessageType::Notice(NoticeMessageEventContent { formatted, .. })
    | MessageType::Text(TextMessageEventContent { formatted, .. }) = msgtype
    {
        formatted.take_if(|formatted| !is_parsable(&formatted.body));
    }
}

#[cfg(test)]
mod tests {
    use assert_matches::assert_matches;
    use ruma::events::room::message::{MessageType, TextMessageEventContent};

    use super::{MAX_TAGS, is_parsable, keep_parsable};

    #[test]
    fn test_ordinary_html_is_parsable() {
        assert!(is_parsable(""));
        assert!(is_parsable("1 < 2"));
        assert!(is_parsable("<p>Some <b>bold <i>words</i></b>, a <a href=\"#\">link</a></p>"));
        // A large table, and many formatting tags.
        let row = format!("<tr>{}</tr>", "<td>1</td>".repeat(9));
        assert!(is_parsable(&format!("<table>{}</table>", row.repeat(99))));
        assert!(is_parsable(&"<b>word</b> ".repeat(150)));
    }

    #[test]
    fn test_too_many_tags_are_not_parsable() {
        assert!(is_parsable(&"<p>".repeat(MAX_TAGS)));
        assert!(!is_parsable(&"<p>".repeat(MAX_TAGS + 1)));
        assert!(!is_parsable(&"</p>".repeat(MAX_TAGS + 1)));
    }

    #[test]
    fn test_a_long_message_may_have_fewer_formatting_tags() {
        let formatted = |tags: usize, paragraphs: usize| {
            format!("{}{}", "<B>".repeat(tags), "<p>word".repeat(paragraphs))
        };
        assert!(is_parsable(&formatted(15, 1_900)));
        assert!(!is_parsable(&formatted(20, 1_900)));
        assert!(is_parsable(&formatted(100, 200)));
        assert!(!is_parsable(&formatted(100, 300)));
        // Closed or not.
        assert!(!is_parsable(&format!("{}{}", "<b></b>".repeat(100), "<p>word".repeat(300))));
    }

    #[test]
    fn test_a_message_keeps_its_plain_text_where_its_html_is_dropped() {
        let kept = |html: String| {
            let mut msgtype = MessageType::Text(TextMessageEventContent::html("plain", html));
            keep_parsable(&mut msgtype);
            assert_matches!(msgtype, MessageType::Text(text) => text)
        };

        let text = kept("<p>rich</p>".to_owned());
        assert_eq!(text.formatted.unwrap().body, "<p>rich</p>");

        let text = kept("<p>rich".repeat(MAX_TAGS + 1));
        assert_eq!(text.body, "plain");
        assert!(text.formatted.is_none());
    }
}
