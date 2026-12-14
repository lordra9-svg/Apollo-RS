// SPDX-License-Identifier: Apache-2.0
//! /applist - the applications a client may launch. Milestone 1 exposes the
//! desktop plus one configurable example; real app scraping comes later.

#[derive(Debug, Clone)]
pub struct App {
    pub id: u32,
    pub title: String,
    pub hdr: bool,
}

#[derive(Debug, Clone)]
pub struct AppList {
    pub apps: Vec<App>,
}

impl Default for AppList {
    fn default() -> Self {
        Self {
            apps: vec![
                App {
                    id: 1,
                    title: "Desktop".to_string(),
                    hdr: false,
                },
                App {
                    id: 2,
                    title: "Steam Big Picture".to_string(),
                    hdr: false,
                },
            ],
        }
    }
}

impl AppList {
    pub fn to_xml(&self) -> String {
        let mut out = String::from(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<root status_code=\"200\">\n",
        );
        for app in &self.apps {
            out.push_str("  <App>\n");
            out.push_str(&format!(
                "    <AppTitle>{}</AppTitle>\n",
                escape(&app.title)
            ));
            out.push_str(&format!("    <ID>{}</ID>\n", app.id));
            out.push_str(&format!(
                "    <IsHdrSupported>{}</IsHdrSupported>\n",
                if app.hdr { 1 } else { 0 }
            ));
            out.push_str("  </App>\n");
        }
        out.push_str("</root>\n");
        out
    }
}

fn escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_lists_apps_with_fields() {
        let xml = AppList::default().to_xml();
        assert!(xml.contains("<AppTitle>Desktop</AppTitle>"));
        assert!(xml.contains("<ID>1</ID>"));
        assert!(xml.contains("<IsHdrSupported>0</IsHdrSupported>"));
        assert!(xml.contains("<AppTitle>Steam Big Picture</AppTitle>"));
    }

    #[test]
    fn xml_escapes_titles() {
        let list = AppList {
            apps: vec![App {
                id: 7,
                title: "A & B <C> \"D\"".to_string(),
                hdr: true,
            }],
        };
        let xml = list.to_xml();
        assert!(xml.contains("<AppTitle>A &amp; B &lt;C&gt; &quot;D&quot;</AppTitle>"));
        assert!(xml.contains("<IsHdrSupported>1</IsHdrSupported>"));
    }
}
