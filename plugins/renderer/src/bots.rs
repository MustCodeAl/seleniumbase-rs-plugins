//! Prerender.io-style crawler User-Agent detection, `_escaped_fragment_` matching,
//! static-asset filtering, and prerender loop protection.

use url::form_urlencoded;

/// Default crawler User-Agent substrings recognized by [`BotDetector`].
pub const DEFAULT_BOT_USER_AGENTS: &[&str] = &[
    "googlebot",
    "yahoo! slurp",
    "bingbot",
    "yandex",
    "baiduspider",
    "facebookexternalhit",
    "twitterbot",
    "rogerbot",
    "linkedinbot",
    "embedly",
    "quora link preview",
    "showyoubot",
    "outbrain",
    "pinterest/0.",
    "developers.google.com/+/web/snippet",
    "slackbot",
    "vkshare",
    "w3c_validator",
    "redditbot",
    "applebot",
    "whatsapp",
    "flipboard",
    "tumblr",
    "bitlybot",
    "skypeuripreview",
    "nuzzel",
    "discordbot",
    "google page speed",
    "qwantify",
    "pinterestbot",
    "bitrix link preview",
    "xing-contenttabreceiver",
    "chrome-lighthouse",
    "telegrambot",
    "oai-searchbot",
    "chatgpt-user",
    "gptbot",
    "claudebot",
    "perplexitybot",
    "anthropic-ai",
];

/// Default static asset file extensions passed through without prerendering.
pub const DEFAULT_IGNORED_EXTENSIONS: &[&str] = &[
    ".js", ".css", ".xml", ".less", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".doc", ".txt",
    ".ico", ".rss", ".zip", ".mp3", ".rar", ".exe", ".wmv", ".avi", ".ppt", ".mpg", ".mpeg",
    ".tif", ".wav", ".mov", ".psd", ".ai", ".xls", ".mp4", ".m4a", ".swf", ".dat", ".dmg", ".iso",
    ".flv", ".m4v", ".torrent", ".ttf", ".woff", ".woff2", ".svg", ".eot", ".webp", ".avif",
    ".map", ".json",
];

/// Why a request qualified for prerendering.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TriggerReason {
    /// Request `User-Agent` matched a configured crawler pattern.
    BotUserAgent(String),
    /// Request query string contained the `_escaped_fragment_` parameter.
    EscapedFragment,
    /// Request included an explicit prerender trigger header (such as `X-Bufferbot`).
    ExplicitHeader(String),
}

/// Why a request was passed through directly to the origin application.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PassThroughReason {
    /// HTTP method was neither `GET` nor `HEAD`.
    UnsupportedMethod,
    /// Request carried a prerender loop-guard header or `Prerender` User-Agent token.
    AlreadyPrerendered,
    /// Path ended with an ignored static asset extension.
    IgnoredExtension(String),
    /// Path matched an ignored prefix.
    IgnoredPath(String),
    /// Request did not match any bot User-Agent, `_escaped_fragment_`, or trigger header.
    NotABot,
}

/// Outcome returned by [`BotDetector::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrerenderDecision {
    /// Intercept and serve a prerendered HTML snapshot.
    Prerender(TriggerReason),
    /// Forward the request unchanged to the origin server.
    PassThrough(PassThroughReason),
}

impl PrerenderDecision {
    /// Returns `true` when this decision routes the request through the prerender service.
    #[must_use]
    pub const fn is_prerender(&self) -> bool {
        matches!(self, Self::Prerender(_))
    }
}

/// HTTP request attributes inspected by [`BotDetector::evaluate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotCheckRequest<'a> {
    /// HTTP method (`GET`, `HEAD`, `POST`, etc.).
    pub method: &'a str,
    /// Request path and optional query string (e.g. `"/products?page=2"`).
    pub path_and_query: &'a str,
    /// Optional `User-Agent` request header value.
    pub user_agent: Option<&'a str>,
    /// Optional `X-Bufferbot` request header value.
    pub bufferbot: Option<&'a str>,
    /// Optional prerender loop-guard header value (such as `X-Prerender`).
    pub prerender_marker: Option<&'a str>,
}

impl<'a> BotCheckRequest<'a> {
    /// Builds a `GET` request inspection envelope for `path_and_query`.
    #[must_use]
    pub const fn get(path_and_query: &'a str) -> Self {
        Self {
            method: "GET",
            path_and_query,
            user_agent: None,
            bufferbot: None,
            prerender_marker: None,
        }
    }

    /// Overrides the HTTP method inspected by [`BotDetector`].
    #[must_use]
    pub const fn with_method(mut self, method: &'a str) -> Self {
        self.method = method;
        self
    }

    /// Attaches the `User-Agent` header value.
    #[must_use]
    pub const fn with_user_agent(mut self, user_agent: &'a str) -> Self {
        self.user_agent = Some(user_agent);
        self
    }

    /// Attaches the `X-Bufferbot` header value.
    #[must_use]
    pub const fn with_bufferbot(mut self, value: &'a str) -> Self {
        self.bufferbot = Some(value);
        self
    }

    /// Attaches a loop-prevention header marker (such as `X-Prerender`).
    #[must_use]
    pub const fn with_prerender_marker(mut self, value: &'a str) -> Self {
        self.prerender_marker = Some(value);
        self
    }
}

/// Configurable Prerender.io-style bot detector and request eligibility filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BotDetector {
    bot_user_agents: Vec<String>,
    ignored_extensions: Vec<String>,
    ignored_paths: Vec<String>,
}

impl Default for BotDetector {
    fn default() -> Self {
        Self {
            bot_user_agents: DEFAULT_BOT_USER_AGENTS
                .iter()
                .map(|item| (*item).to_owned())
                .collect(),
            ignored_extensions: DEFAULT_IGNORED_EXTENSIONS
                .iter()
                .map(|item| (*item).to_owned())
                .collect(),
            ignored_paths: Vec::new(),
        }
    }
}

impl BotDetector {
    /// Creates a [`BotDetector`] seeded with [`DEFAULT_BOT_USER_AGENTS`] and [`DEFAULT_IGNORED_EXTENSIONS`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends additional lowercase crawler User-Agent substrings to recognize.
    #[must_use]
    pub fn with_extra_bots(mut self, bots: impl IntoIterator<Item = String>) -> Self {
        for bot in bots {
            let normalized = bot.trim().to_ascii_lowercase();
            if !normalized.is_empty() && !self.bot_user_agents.contains(&normalized) {
                self.bot_user_agents.push(normalized);
            }
        }
        self
    }

    /// Appends additional static asset extensions (normalized with a leading `.`) to ignore.
    #[must_use]
    pub fn with_extra_ignored_extensions(
        mut self,
        extensions: impl IntoIterator<Item = String>,
    ) -> Self {
        for ext in extensions {
            let trimmed = ext.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = if trimmed.starts_with('.') {
                trimmed
            } else {
                format!(".{trimmed}")
            };
            if !self.ignored_extensions.contains(&normalized) {
                self.ignored_extensions.push(normalized);
            }
        }
        self
    }

    /// Appends URL path prefixes (such as `"/api/"` or `"/admin"`) that bypass prerendering.
    #[must_use]
    pub fn with_ignored_paths(mut self, prefixes: impl IntoIterator<Item = String>) -> Self {
        for prefix in prefixes {
            let trimmed = prefix.trim();
            if !trimmed.is_empty() {
                self.ignored_paths.push(trimmed.to_owned());
            }
        }
        self
    }

    /// Returns the matching crawler pattern if `user_agent` identifies a known bot.
    #[must_use]
    pub fn match_bot_user_agent(&self, user_agent: &str) -> Option<&str> {
        let lower = user_agent.to_ascii_lowercase();
        self.bot_user_agents
            .iter()
            .find(|bot| lower.contains(bot.as_str()))
            .map(String::as_str)
    }

    /// Evaluates whether `request` should be prerendered or passed through to the origin.
    #[must_use]
    pub fn evaluate(&self, request: &BotCheckRequest<'_>) -> PrerenderDecision {
        if !request.method.eq_ignore_ascii_case("GET")
            && !request.method.eq_ignore_ascii_case("HEAD")
        {
            return PrerenderDecision::PassThrough(PassThroughReason::UnsupportedMethod);
        }

        if request
            .prerender_marker
            .is_some_and(|val| !val.trim().is_empty())
            || request
                .user_agent
                .is_some_and(|ua| ua.to_ascii_lowercase().contains("prerender"))
        {
            return PrerenderDecision::PassThrough(PassThroughReason::AlreadyPrerendered);
        }

        let without_fragment = request
            .path_and_query
            .split_once('#')
            .map_or(request.path_and_query, |(before, _)| before);
        let (path, query) = without_fragment
            .split_once('?')
            .map_or((without_fragment, ""), |(p, q)| (p, q));

        if let Some(prefix) = self
            .ignored_paths
            .iter()
            .find(|prefix| path.starts_with(prefix.as_str()))
        {
            return PrerenderDecision::PassThrough(PassThroughReason::IgnoredPath(prefix.clone()));
        }

        let path_lower = path.to_ascii_lowercase();
        if let Some(ext) = self
            .ignored_extensions
            .iter()
            .find(|ext| path_lower.ends_with(ext.as_str()))
        {
            return PrerenderDecision::PassThrough(PassThroughReason::IgnoredExtension(
                ext.clone(),
            ));
        }

        if form_urlencoded::parse(query.as_bytes()).any(|(key, _)| key == "_escaped_fragment_") {
            return PrerenderDecision::Prerender(TriggerReason::EscapedFragment);
        }

        if request.bufferbot.is_some_and(|val| !val.trim().is_empty()) {
            return PrerenderDecision::Prerender(TriggerReason::ExplicitHeader(
                "x-bufferbot".to_owned(),
            ));
        }

        if let Some(ua) = request.user_agent
            && let Some(matched) = self.match_bot_user_agent(ua)
        {
            return PrerenderDecision::Prerender(TriggerReason::BotUserAgent(matched.to_owned()));
        }

        PrerenderDecision::PassThrough(PassThroughReason::NotABot)
    }
}
