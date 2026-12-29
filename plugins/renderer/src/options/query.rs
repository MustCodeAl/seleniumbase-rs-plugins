//! Dot-notation URL query parameter parsers for [`RenderOptions`], [`ScreenshotOptions`],
//! and [`PdfOptions`].

use url::form_urlencoded;

use super::{
    BackgroundGraphics, BackgroundMode, CaptureScope, ClipRegion, Credentials, DeviceProfile,
    EmulateMedia, HeaderFooterMode, PageSizeMode, PdfOptions, PdfOrientation, RenderOptions,
    ScreenshotEncoding, ScreenshotFormat, ScreenshotOptions, Viewport, WaitUntil,
};
use crate::policy::RenderError;

pub(crate) fn parse_bool_flag(key: &str, raw: &str) -> Result<bool, RenderError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(RenderError::InvalidInput(format!(
            "query parameter `{key}` must be a boolean (`true` or `false`), got `{raw}`"
        ))),
    }
}

fn parse_u64(key: &str, raw: &str) -> Result<u64, RenderError> {
    raw.trim().parse::<u64>().map_err(|_| {
        RenderError::InvalidInput(format!(
            "query parameter `{key}` must be an unsigned integer, got `{raw}`"
        ))
    })
}

fn parse_u32(key: &str, raw: &str) -> Result<u32, RenderError> {
    raw.trim().parse::<u32>().map_err(|_| {
        RenderError::InvalidInput(format!(
            "query parameter `{key}` must be an unsigned 32-bit integer, got `{raw}`"
        ))
    })
}

fn parse_u8(key: &str, raw: &str) -> Result<u8, RenderError> {
    raw.trim().parse::<u8>().map_err(|_| {
        RenderError::InvalidInput(format!(
            "query parameter `{key}` must be an integer between 0 and 255, got `{raw}`"
        ))
    })
}

fn parse_f64(key: &str, raw: &str) -> Result<f64, RenderError> {
    raw.trim().parse::<f64>().map_err(|_| {
        RenderError::InvalidInput(format!(
            "query parameter `{key}` must be a number, got `{raw}`"
        ))
    })
}

fn parse_wait_until(raw: &str) -> Result<WaitUntil, RenderError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "load" => Ok(WaitUntil::Load),
        "domcontentloaded" | "dom-content-loaded" | "dom_content_loaded" => {
            Ok(WaitUntil::DomContentLoaded)
        }
        "networkidle" | "network-idle" | "network_idle" | "networkidle0" | "networkidle2" => {
            Ok(WaitUntil::NetworkIdle)
        }
        _ => Err(RenderError::InvalidInput(format!(
            "invalid wait_until value `{raw}`"
        ))),
    }
}

fn parse_emulate_media(raw: &str) -> Result<EmulateMedia, RenderError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "screen" => Ok(EmulateMedia::Screen),
        "print" => Ok(EmulateMedia::Print),
        _ => Err(RenderError::InvalidInput(format!(
            "invalid emulate_media value `{raw}`; expected `screen` or `print`"
        ))),
    }
}

impl RenderOptions {
    fn apply_query_param(&mut self, key: &str, value: &str) -> Result<bool, RenderError> {
        match key {
            "url" => value.clone_into(&mut self.url),
            "timeout" | "timeout_ms" => self.timeout_ms = Some(parse_u64(key, value)?),
            "wait_until" | "waitUntil" => self.wait_until = parse_wait_until(value)?,
            "wait_for_selector" | "waitForSelector" => {
                self.wait_for_selector = Some(value.to_owned());
            }
            "delay_ms" | "delayMs" => self.delay_ms = Some(parse_u64(key, value)?),
            "emulate_media" | "emulateMedia" => {
                self.emulate_media = Some(parse_emulate_media(value)?);
            }
            "user_agent" | "userAgent" => self.user_agent = Some(value.to_owned()),
            "block_resources" | "blockResources" => {
                for item in value.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    self.block_resources.push(item.to_owned());
                }
            }
            "viewport.width" => {
                self.viewport.get_or_insert_with(Viewport::default).width = parse_u32(key, value)?;
            }
            "viewport.height" => {
                self.viewport.get_or_insert_with(Viewport::default).height = parse_u32(key, value)?;
            }
            "viewport.device_scale_factor" | "viewport.deviceScaleFactor" => {
                self.viewport
                    .get_or_insert_with(Viewport::default)
                    .device_scale_factor = parse_f64(key, value)?;
            }
            "viewport.mobile" | "viewport.isMobile" | "viewport.device_profile" => {
                let profile = match value.trim().to_ascii_lowercase().as_str() {
                    "mobile" => DeviceProfile::Mobile,
                    "desktop" => DeviceProfile::Desktop,
                    _ if parse_bool_flag(key, value)? => DeviceProfile::Mobile,
                    _ => DeviceProfile::Desktop,
                };
                self.viewport
                    .get_or_insert_with(Viewport::default)
                    .device_profile = profile;
            }
            "credentials.username" => {
                let creds = self.credentials.get_or_insert_with(Credentials::default);
                value.clone_into(&mut creds.username);
            }
            "credentials.password" => {
                let creds = self.credentials.get_or_insert_with(Credentials::default);
                value.clone_into(&mut creds.password);
            }
            _ => {
                if let Some(header_name) = key
                    .strip_prefix("extra_headers.")
                    .or_else(|| key.strip_prefix("extraHeaders."))
                {
                    self.extra_headers
                        .insert(header_name.to_owned(), value.to_owned());
                    return Ok(true);
                }
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Parses dot-notation GET query parameters (such as `url=...&viewport.width=1920`).
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] for unknown parameters, bad types, or missing `url`.
    pub fn from_query_str(raw_query: &str) -> Result<Self, RenderError> {
        let mut options = Self::default();
        for (key, value) in form_urlencoded::parse(raw_query.as_bytes()) {
            if !options.apply_query_param(&key, &value)? {
                return Err(RenderError::InvalidInput(format!(
                    "unknown query parameter `{key}`"
                )));
            }
        }
        options.validate()?;
        Ok(options)
    }
}

impl ScreenshotOptions {
    /// Parses dot-notation GET query parameters for `/screenshot` (including `clip.x=0`).
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] for unknown parameters, bad types, or missing `url`.
    pub fn from_query_str(raw_query: &str) -> Result<Self, RenderError> {
        let mut options = Self::default();
        for (key, value) in form_urlencoded::parse(raw_query.as_bytes()) {
            if options.render.apply_query_param(&key, &value)? {
                continue;
            }
            match key.as_ref() {
                "format" | "type" => {
                    options.format = match value.trim().to_ascii_lowercase().as_str() {
                        "png" => ScreenshotFormat::Png,
                        "jpeg" | "jpg" => ScreenshotFormat::Jpeg,
                        "webp" => ScreenshotFormat::Webp,
                        _ => {
                            return Err(RenderError::InvalidInput(format!(
                                "invalid screenshot format `{value}`"
                            )));
                        }
                    };
                }
                "quality" => options.quality = Some(parse_u8(&key, &value)?),
                "full_page" | "fullPage" | "capture_scope" => {
                    options.capture_scope = match value.trim().to_ascii_lowercase().as_str() {
                        "full-page" | "full_page" => CaptureScope::FullPage,
                        "viewport" => CaptureScope::Viewport,
                        _ if parse_bool_flag(&key, &value)? => CaptureScope::FullPage,
                        _ => CaptureScope::Viewport,
                    };
                }
                "omit_background" | "omitBackground" | "background" => {
                    options.background = match value.trim().to_ascii_lowercase().as_str() {
                        "omit" => BackgroundMode::Omit,
                        "preserve" => BackgroundMode::Preserve,
                        _ if parse_bool_flag(&key, &value)? => BackgroundMode::Omit,
                        _ => BackgroundMode::Preserve,
                    };
                }
                "encoding" => {
                    options.encoding = match value.trim().to_ascii_lowercase().as_str() {
                        "binary" => ScreenshotEncoding::Binary,
                        "base64" => ScreenshotEncoding::Base64,
                        _ => {
                            return Err(RenderError::InvalidInput(format!(
                                "invalid screenshot encoding `{value}`"
                            )));
                        }
                    };
                }
                "clip.x" => {
                    options.clip.get_or_insert_with(ClipRegion::default).x =
                        parse_f64(&key, &value)?;
                }
                "clip.y" => {
                    options.clip.get_or_insert_with(ClipRegion::default).y =
                        parse_f64(&key, &value)?;
                }
                "clip.width" => {
                    options.clip.get_or_insert_with(ClipRegion::default).width =
                        parse_f64(&key, &value)?;
                }
                "clip.height" => {
                    options.clip.get_or_insert_with(ClipRegion::default).height =
                        parse_f64(&key, &value)?;
                }
                "clip.scale" => {
                    options.clip.get_or_insert_with(ClipRegion::default).scale =
                        parse_f64(&key, &value)?;
                }
                _ => {
                    return Err(RenderError::InvalidInput(format!(
                        "unknown screenshot query parameter `{key}`"
                    )));
                }
            }
        }
        options.validate()?;
        Ok(options)
    }
}

impl PdfOptions {
    /// Parses dot-notation GET query parameters for `/pdf` (including `margin.top=10mm`).
    ///
    /// # Errors
    ///
    /// Returns [`RenderError::InvalidInput`] for unknown parameters, bad types, or missing `url`.
    pub fn from_query_str(raw_query: &str) -> Result<Self, RenderError> {
        let mut options = Self::default();
        for (key, value) in form_urlencoded::parse(raw_query.as_bytes()) {
            if options.render.apply_query_param(&key, &value)? {
                continue;
            }
            match key.as_ref() {
                "landscape" | "orientation" => {
                    options.orientation = match value.trim().to_ascii_lowercase().as_str() {
                        "landscape" => PdfOrientation::Landscape,
                        "portrait" => PdfOrientation::Portrait,
                        _ if parse_bool_flag(&key, &value)? => PdfOrientation::Landscape,
                        _ => PdfOrientation::Portrait,
                    };
                }
                "print_background" | "printBackground" | "background_graphics" => {
                    options.background_graphics = match value.trim().to_ascii_lowercase().as_str() {
                        "print" => BackgroundGraphics::Print,
                        "omit" => BackgroundGraphics::Omit,
                        _ if parse_bool_flag(&key, &value)? => BackgroundGraphics::Print,
                        _ => BackgroundGraphics::Omit,
                    };
                }
                "display_header_footer" | "displayHeaderFooter" | "header_footer" => {
                    options.header_footer = match value.trim().to_ascii_lowercase().as_str() {
                        "display" => HeaderFooterMode::Display,
                        "hidden" => HeaderFooterMode::Hidden,
                        _ if parse_bool_flag(&key, &value)? => HeaderFooterMode::Display,
                        _ => HeaderFooterMode::Hidden,
                    };
                }
                "header_template" | "headerTemplate" => {
                    options.header_template = Some(value.into_owned());
                }
                "footer_template" | "footerTemplate" => {
                    options.footer_template = Some(value.into_owned());
                }
                "scale" => options.scale = parse_f64(&key, &value)?,
                "paper_width" | "paperWidth" => options.paper_width = parse_f64(&key, &value)?,
                "paper_height" | "paperHeight" => options.paper_height = parse_f64(&key, &value)?,
                "page_ranges" | "pageRanges" => options.page_ranges = Some(value.into_owned()),
                "prefer_css_page_size"
                | "preferCssPageSize"
                | "preferCSSPageSize"
                | "page_size_mode" => {
                    options.page_size_mode = match value.trim().to_ascii_lowercase().as_str() {
                        "prefer-css" | "prefer_css" => PageSizeMode::PreferCss,
                        "paper-dimensions" | "paper_dimensions" => PageSizeMode::PaperDimensions,
                        _ if parse_bool_flag(&key, &value)? => PageSizeMode::PreferCss,
                        _ => PageSizeMode::PaperDimensions,
                    };
                }
                "margin.top" => options.margin.top = Some(value.into_owned()),
                "margin.right" => options.margin.right = Some(value.into_owned()),
                "margin.bottom" => options.margin.bottom = Some(value.into_owned()),
                "margin.left" => options.margin.left = Some(value.into_owned()),
                "filename" => options.filename = Some(value.into_owned()),
                _ => {
                    return Err(RenderError::InvalidInput(format!(
                        "unknown pdf query parameter `{key}`"
                    )));
                }
            }
        }
        options.validate()?;
        Ok(options)
    }
}
