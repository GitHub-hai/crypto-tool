pub mod icons;
pub mod theme;

use std::path::Path;

use eframe::egui::{
    self, Align, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, Layout, RichText,
    Stroke,
};
use rand::RngCore;

use crate::crypto::asymmetric::{
    ed25519_sign, ed25519_verify, generate_ed25519_keypair, generate_rsa_keypair,
    load_ed25519_private_key_from_pem, load_ed25519_public_key_from_pem,
    load_rsa_private_key_from_pem, load_rsa_public_key_from_pem, rsa_decrypt, rsa_encrypt,
    rsa_sign, rsa_verify, serialize_ed25519_private_key, serialize_ed25519_public_key,
    serialize_rsa_private_key, serialize_rsa_public_key,
};
use crate::crypto::encoding::{from_base64, from_hex, to_base64, to_hex};
use crate::crypto::hash::{derive_key, hash_data, hmac_sign, sm3_salted_hash};
use crate::crypto::sm2::{
    generate_sm2_keypair, load_sm2_private_key_from_pem, load_sm2_public_key_from_pem, sm2_decrypt,
    sm2_encrypt, sm2_keypair_to_pem, sm2_sign, sm2_verify, Sm2Mode,
};
use crate::crypto::symmetric::{
    decrypt_packaged, encrypt_packaged, generate_aes_key, generate_sm4_key, SymmetricAlgo,
};
use crate::gui::icons::{draw_icon, icon_button, IconKind};
use crate::gui::theme::{StatusKind, ThemeMode, ThemePalette};
use crate::utils::{copy_to_clipboard, read_file, read_text_file, write_file};

const GITHUB_URL: &str = "https://github.com/GitHub-hai/crypto-tool";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Symmetric,
    Asymmetric,
    Hash,
    Encode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputFormat {
    Text,
    Base64,
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Base64,
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AsymAlgo {
    Rsa,
    Sm2,
    Ed25519,
}

impl AsymAlgo {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::Sm2 => "SM2",
            Self::Ed25519 => "Ed25519",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlgo {
    Sm3,
    Sm3Salt,
    Md5,
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlgo {
    fn label(&self) -> &'static str {
        match self {
            Self::Sm3 => "SM3",
            Self::Sm3Salt => "SM3+SALT",
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha384 => "SHA384",
            Self::Sha512 => "SHA512",
        }
    }

    fn key(&self) -> &'static str {
        match self {
            Self::Sm3 => "sm3",
            Self::Sm3Salt => "sm3+salt",
            Self::Md5 => "md5",
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EncodeFormat {
    Base64,
    Hex,
}

pub struct CryptoApp {
    theme_mode: ThemeMode,
    active_tab: ActiveTab,
    show_about: bool,
    status_msg: String,
    status_kind: StatusKind,

    // Tab 1: Symmetric
    sym_algo: SymmetricAlgo,
    sym_use_pwd: bool,
    sym_password: String,
    sym_key: String,
    sym_line_mode: bool,
    sym_in_fmt: InputFormat,
    sym_out_fmt: OutputFormat,
    sym_input: String,
    sym_output: String,

    // Tab 2: Asymmetric
    asym_algo: AsymAlgo,
    asym_sm2_mode: Sm2Mode,
    asym_pub_path: String,
    asym_priv_path: String,
    asym_in_fmt: InputFormat,
    asym_out_fmt: OutputFormat,
    asym_input: String,
    asym_output: String,

    // Tab 3: Hash & HMAC
    hash_algo: HashAlgo,
    hash_hmac_mode: bool,
    hash_salt: String,
    hash_hmac_key: String,
    hash_input: String,
    hash_output: String,

    // Tab 4: Encode
    enc_format: EncodeFormat,
    enc_input: String,
    enc_output: String,
}

impl Default for CryptoApp {
    fn default() -> Self {
        Self {
            theme_mode: ThemeMode::Dark,
            active_tab: ActiveTab::Symmetric,
            show_about: false,
            status_msg: "Ready".to_string(),
            status_kind: StatusKind::Info,

            sym_algo: SymmetricAlgo::Sm4Ecb,
            sym_use_pwd: false,
            sym_password: String::new(),
            sym_key: String::new(),
            sym_line_mode: true,
            sym_in_fmt: InputFormat::Text,
            sym_out_fmt: OutputFormat::Hex,
            sym_input: String::new(),
            sym_output: String::new(),

            asym_algo: AsymAlgo::Rsa,
            asym_sm2_mode: Sm2Mode::C1C2C3,
            asym_pub_path: String::new(),
            asym_priv_path: String::new(),
            asym_in_fmt: InputFormat::Text,
            asym_out_fmt: OutputFormat::Base64,
            asym_input: String::new(),
            asym_output: String::new(),

            hash_algo: HashAlgo::Sha256,
            hash_hmac_mode: false,
            hash_salt: String::new(),
            hash_hmac_key: String::new(),
            hash_input: String::new(),
            hash_output: String::new(),

            enc_format: EncodeFormat::Base64,
            enc_input: String::new(),
            enc_output: String::new(),
        }
    }
}

/// Launch the `eframe` desktop GUI.
pub fn run() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(format!(
                "Crypto Tool — 加解密工具箱 v{}",
                env!("CARGO_PKG_VERSION")
            ))
            .with_inner_size([1040.0, 740.0])
            .with_min_inner_size([840.0, 600.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Crypto Tool",
        options,
        Box::new(|cc| {
            setup_fonts(&cc.egui_ctx);
            let app = CryptoApp::default();
            ThemePalette::for_mode(app.theme_mode).apply(&cc.egui_ctx);
            Ok(Box::new(app))
        }),
    )
}

/// Load a system CJK font so Chinese UI labels and text render crisply across OSes.
fn setup_fonts(ctx: &egui::Context) {
    let candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/STHeiti Light.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",
    ];

    let mut fonts = FontDefinitions::default();
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            fonts.font_data.insert(
                "cjk".to_owned(),
                std::sync::Arc::new(FontData::from_owned(bytes)),
            );
            if let Some(prop) = fonts.families.get_mut(&FontFamily::Proportional) {
                prop.push("cjk".to_owned());
            }
            if let Some(mono) = fonts.families.get_mut(&FontFamily::Monospace) {
                mono.push("cjk".to_owned());
            }
            break;
        }
    }
    ctx.set_fonts(fonts);
}

impl CryptoApp {
    fn set_status(&mut self, msg: impl Into<String>, kind: StatusKind) {
        self.status_msg = msg.into();
        self.status_kind = kind;
    }

    fn copy_text(&mut self, text: &str) {
        if text.is_empty() {
            self.set_status("Nothing to copy.", StatusKind::Warning);
            return;
        }
        match copy_to_clipboard(text) {
            Ok(()) => self.set_status("Copied to clipboard.", StatusKind::Success),
            Err(e) => self.set_status(format!("Clipboard error: {e}"), StatusKind::Error),
        }
    }

    fn load_file_into(&mut self, target: &mut String) {
        if let Some(path) = rfd::FileDialog::new().pick_file() {
            match read_file(&path) {
                Ok(data) => {
                    match String::from_utf8(data) {
                        Ok(s) => *target = s,
                        Err(e) => *target = to_base64(e.as_bytes()),
                    }
                    self.set_status(format!("Loaded: {}", path.display()), StatusKind::Info);
                }
                Err(e) => self.set_status(format!("Failed to read file: {e}"), StatusKind::Error),
            }
        }
    }

    fn save_text_file(&mut self, text: &str) {
        if text.is_empty() {
            self.set_status("Output is empty; nothing to save.", StatusKind::Warning);
            return;
        }
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("Text Files", &["txt"])
            .add_filter("All Files", &["*"])
            .save_file()
        {
            match write_file(&path, text.as_bytes()) {
                Ok(()) => {
                    self.set_status(format!("Saved to: {}", path.display()), StatusKind::Success)
                }
                Err(e) => self.set_status(format!("Failed to save file: {e}"), StatusKind::Error),
            }
        }
    }

    fn card_frame(palette: &ThemePalette) -> egui::Frame {
        egui::Frame::new()
            .fill(palette.card)
            .stroke(Stroke::new(1.0_f32, palette.border.gamma_multiply(0.55)))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(egui::Margin::same(12))
    }

    fn parse_input_bytes(text: &str, fmt: InputFormat) -> Result<Vec<u8>, String> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err("Input is empty.".to_string());
        }
        match fmt {
            InputFormat::Text => Ok(trimmed.as_bytes().to_vec()),
            InputFormat::Base64 => from_base64(trimmed).map_err(|e| e.to_string()),
            InputFormat::Hex => from_hex(trimmed).map_err(|e| e.to_string()),
        }
    }

    fn format_output_bytes(data: &[u8], fmt: OutputFormat) -> String {
        match fmt {
            OutputFormat::Hex => to_hex(data),
            OutputFormat::Base64 => to_base64(data),
        }
    }

    fn load_sym_key_bytes(&self) -> Result<Vec<u8>, String> {
        let key_str = self.sym_key.trim();
        if key_str.is_empty() {
            return Err("Key not provided.".to_string());
        }
        if Path::new(key_str).is_file() {
            return read_file(key_str).map_err(|e| e.to_string());
        }
        if let Ok(b) = from_hex(key_str) {
            return Ok(b);
        }
        if let Ok(b) = from_base64(key_str) {
            return Ok(b);
        }
        Ok(key_str.as_bytes().to_vec())
    }

    fn sym_generate_key(&mut self) {
        if self.sym_algo.is_sm4() {
            self.sym_key = to_hex(&generate_sm4_key());
        } else {
            match generate_aes_key(256) {
                Ok(k) => self.sym_key = to_base64(&k),
                Err(e) => {
                    self.set_status(e.to_string(), StatusKind::Error);
                    return;
                }
            }
        }
        self.set_status(
            format!("Generated {} key.", self.sym_algo.as_str()),
            StatusKind::Success,
        );
    }

    fn sym_encrypt(&mut self) {
        if self.sym_input.trim().is_empty() {
            self.set_status("Please enter data to encrypt.", StatusKind::Warning);
            return;
        }
        if self.sym_use_pwd && self.sym_password.is_empty() {
            self.set_status("Please enter a password.", StatusKind::Warning);
            return;
        }

        let base_key = if self.sym_use_pwd {
            None
        } else {
            match self.load_sym_key_bytes() {
                Ok(k) => Some(k),
                Err(e) => {
                    self.set_status(e, StatusKind::Error);
                    return;
                }
            }
        };

        if self.sym_line_mode && self.sym_in_fmt == InputFormat::Text {
            let mut results = Vec::new();
            let mut count = 0usize;
            for line in self.sym_input.split('\n') {
                if line.trim().is_empty() {
                    results.push(String::new());
                    continue;
                }
                let ct_res = if self.sym_use_pwd {
                    let mut salt = [0u8; 16];
                    rand::thread_rng().fill_bytes(&mut salt);
                    let k = derive_key(&self.sym_password, &salt, 32, 600_000);
                    encrypt_packaged(self.sym_algo, line.as_bytes(), &k).map(|mut body| {
                        let mut pkg = Vec::with_capacity(16 + body.len());
                        pkg.extend_from_slice(&salt);
                        pkg.append(&mut body);
                        pkg
                    })
                } else {
                    encrypt_packaged(self.sym_algo, line.as_bytes(), base_key.as_deref().unwrap())
                };
                match ct_res {
                    Ok(ct) => {
                        results.push(Self::format_output_bytes(&ct, self.sym_out_fmt));
                        count += 1;
                    }
                    Err(e) => {
                        self.set_status(format!("Encryption error: {e}"), StatusKind::Error);
                        return;
                    }
                }
            }
            self.sym_output = results.join("\n");
            self.set_status(
                format!(
                    "Line-by-line encrypted {count} lines with {}.",
                    self.sym_algo.as_str()
                ),
                StatusKind::Success,
            );
        } else {
            let input_data = match Self::parse_input_bytes(&self.sym_input, self.sym_in_fmt) {
                Ok(d) => d,
                Err(e) => {
                    self.set_status(e, StatusKind::Error);
                    return;
                }
            };
            let ct_res = if self.sym_use_pwd {
                let mut salt = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut salt);
                let k = derive_key(&self.sym_password, &salt, 32, 600_000);
                encrypt_packaged(self.sym_algo, &input_data, &k).map(|mut body| {
                    let mut pkg = Vec::with_capacity(16 + body.len());
                    pkg.extend_from_slice(&salt);
                    pkg.append(&mut body);
                    pkg
                })
            } else {
                encrypt_packaged(self.sym_algo, &input_data, base_key.as_deref().unwrap())
            };
            match ct_res {
                Ok(ct) => {
                    let out_len = ct.len();
                    self.sym_output = Self::format_output_bytes(&ct, self.sym_out_fmt);
                    self.set_status(
                        format!(
                            "Encrypted with {} ({} -> {} bytes).",
                            self.sym_algo.as_str(),
                            input_data.len(),
                            out_len
                        ),
                        StatusKind::Success,
                    );
                }
                Err(e) => self.set_status(format!("Encryption error: {e}"), StatusKind::Error),
            }
        }
    }

    fn sym_decrypt(&mut self) {
        if self.sym_input.trim().is_empty() {
            self.set_status("Please enter ciphertext to decrypt.", StatusKind::Warning);
            return;
        }
        if self.sym_use_pwd && self.sym_password.is_empty() {
            self.set_status("Please enter a password.", StatusKind::Warning);
            return;
        }

        let base_key = if self.sym_use_pwd {
            None
        } else {
            match self.load_sym_key_bytes() {
                Ok(k) => Some(k),
                Err(e) => {
                    self.set_status(e, StatusKind::Error);
                    return;
                }
            }
        };

        if self.sym_line_mode {
            let effective_fmt = match self.sym_in_fmt {
                InputFormat::Text => {
                    let first_line = self.sym_input.trim().lines().next().unwrap_or("").trim();
                    if !first_line.is_empty()
                        && first_line.len() >= 32
                        && first_line.chars().all(|c| c.is_ascii_hexdigit())
                    {
                        InputFormat::Hex
                    } else {
                        InputFormat::Base64
                    }
                }
                other => other,
            };

            let mut results = Vec::new();
            let mut ok_count = 0usize;
            for line in self.sym_input.split('\n') {
                let stripped = line.trim();
                if stripped.is_empty() {
                    results.push(String::new());
                    continue;
                }
                let raw = match effective_fmt {
                    InputFormat::Hex => from_hex(stripped),
                    InputFormat::Base64 | InputFormat::Text => from_base64(stripped),
                };
                let data = match raw {
                    Ok(d) => d,
                    Err(_) => {
                        let preview: String = stripped.chars().take(24).collect();
                        results.push(format!("[INVALID: {preview}...]"));
                        continue;
                    }
                };

                let pt_res = if self.sym_use_pwd {
                    if data.len() < 16 {
                        results.push("[INVALID SALT]".to_string());
                        continue;
                    }
                    let k = derive_key(&self.sym_password, &data[..16], 32, 600_000);
                    decrypt_packaged(self.sym_algo, &data[16..], &k)
                } else {
                    decrypt_packaged(self.sym_algo, &data, base_key.as_deref().unwrap())
                };

                match pt_res {
                    Ok(pt) => {
                        ok_count += 1;
                        match String::from_utf8(pt) {
                            Ok(s) => results.push(s),
                            Err(e) => results.push(to_base64(e.as_bytes())),
                        }
                    }
                    Err(_) => results.push("[AUTH / DECRYPT FAILED]".to_string()),
                }
            }
            self.sym_output = results.join("\n");
            self.set_status(
                format!(
                    "Line-by-line decrypted {ok_count} lines with {}.",
                    self.sym_algo.as_str()
                ),
                StatusKind::Success,
            );
        } else {
            let trimmed = self.sym_input.trim();
            let data_res = match self.sym_in_fmt {
                InputFormat::Hex => from_hex(trimmed),
                InputFormat::Base64 | InputFormat::Text => from_base64(trimmed),
            };
            let data = match data_res {
                Ok(d) => d,
                Err(e) => {
                    self.set_status(format!("Decode error: {e}"), StatusKind::Error);
                    return;
                }
            };
            let pt_res = if self.sym_use_pwd {
                if data.len() < 16 {
                    self.set_status("Ciphertext too short for password salt.", StatusKind::Error);
                    return;
                }
                let k = derive_key(&self.sym_password, &data[..16], 32, 600_000);
                decrypt_packaged(self.sym_algo, &data[16..], &k)
            } else {
                decrypt_packaged(self.sym_algo, &data, base_key.as_deref().unwrap())
            };
            match pt_res {
                Ok(pt) => {
                    let pt_len = pt.len();
                    self.sym_output = match String::from_utf8(pt) {
                        Ok(s) => s,
                        Err(e) => to_base64(e.as_bytes()),
                    };
                    self.set_status(
                        format!("Decrypted ({} -> {} bytes).", data.len(), pt_len),
                        StatusKind::Success,
                    );
                }
                Err(e) => self.set_status(format!("Decryption failed: {e}"), StatusKind::Error),
            }
        }
    }

    fn asym_generate_keypair(&mut self) {
        match self.asym_algo {
            AsymAlgo::Rsa => {
                let (sk, pk) = match generate_rsa_keypair(2048) {
                    Ok(pair) => pair,
                    Err(e) => {
                        self.set_status(e.to_string(), StatusKind::Error);
                        return;
                    }
                };
                let (Ok(priv_pem), Ok(pub_pem)) = (
                    serialize_rsa_private_key(&sk),
                    serialize_rsa_public_key(&pk),
                ) else {
                    self.set_status("Failed to serialize RSA keys.", StatusKind::Error);
                    return;
                };
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Save RSA Private Key")
                    .set_file_name("private.pem")
                    .add_filter("PEM files", &["pem"])
                    .save_file()
                {
                    if let Err(e) = write_file(&p, &priv_pem) {
                        self.set_status(e.to_string(), StatusKind::Error);
                        return;
                    }
                    self.asym_priv_path = p.display().to_string();
                }
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Save RSA Public Key")
                    .set_file_name("public.pem")
                    .add_filter("PEM files", &["pem"])
                    .save_file()
                {
                    if let Err(e) = write_file(&p, &pub_pem) {
                        self.set_status(e.to_string(), StatusKind::Error);
                        return;
                    }
                    self.asym_pub_path = p.display().to_string();
                }
                self.set_status("Generated RSA-2048 key pair.", StatusKind::Success);
            }
            AsymAlgo::Sm2 => {
                let (priv_hex, pub_hex) = generate_sm2_keypair();
                let (priv_pem, pub_pem) = sm2_keypair_to_pem(&priv_hex, &pub_hex);
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Save SM2 Private Key")
                    .set_file_name("sm2_private.key")
                    .add_filter("Key files", &["key"])
                    .save_file()
                {
                    if let Err(e) = write_file(&p, priv_pem.as_bytes()) {
                        self.set_status(e.to_string(), StatusKind::Error);
                        return;
                    }
                    self.asym_priv_path = p.display().to_string();
                }
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Save SM2 Public Key")
                    .set_file_name("sm2_public.key")
                    .add_filter("Key files", &["key"])
                    .save_file()
                {
                    if let Err(e) = write_file(&p, pub_pem.as_bytes()) {
                        self.set_status(e.to_string(), StatusKind::Error);
                        return;
                    }
                    self.asym_pub_path = p.display().to_string();
                }
                self.set_status("Generated SM2 key pair.", StatusKind::Success);
            }
            AsymAlgo::Ed25519 => {
                let (sk, pk) = generate_ed25519_keypair();
                let (Ok(priv_pem), Ok(pub_pem)) = (
                    serialize_ed25519_private_key(&sk),
                    serialize_ed25519_public_key(&pk),
                ) else {
                    self.set_status("Failed to serialize Ed25519 keys.", StatusKind::Error);
                    return;
                };
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Save Ed25519 Private Key")
                    .set_file_name("ed25519_private.pem")
                    .add_filter("PEM files", &["pem"])
                    .save_file()
                {
                    if let Err(e) = write_file(&p, &priv_pem) {
                        self.set_status(e.to_string(), StatusKind::Error);
                        return;
                    }
                    self.asym_priv_path = p.display().to_string();
                }
                if let Some(p) = rfd::FileDialog::new()
                    .set_title("Save Ed25519 Public Key")
                    .set_file_name("ed25519_public.pem")
                    .add_filter("PEM files", &["pem"])
                    .save_file()
                {
                    if let Err(e) = write_file(&p, &pub_pem) {
                        self.set_status(e.to_string(), StatusKind::Error);
                        return;
                    }
                    self.asym_pub_path = p.display().to_string();
                }
                self.set_status("Generated Ed25519 key pair.", StatusKind::Success);
            }
        }
    }

    fn asym_encrypt(&mut self) {
        if self.asym_algo == AsymAlgo::Ed25519 {
            self.set_status(
                "Ed25519 is signature-only and cannot encrypt.",
                StatusKind::Warning,
            );
            return;
        }
        let input_data = match Self::parse_input_bytes(&self.asym_input, self.asym_in_fmt) {
            Ok(d) => d,
            Err(e) => {
                self.set_status(e, StatusKind::Warning);
                return;
            }
        };
        let pub_path = self.asym_pub_path.trim();
        if !Path::new(pub_path).is_file() {
            self.set_status(
                format!("Public key file not found: {pub_path}"),
                StatusKind::Error,
            );
            return;
        }
        let ct_res = match self.asym_algo {
            AsymAlgo::Rsa => read_file(pub_path)
                .and_then(|b| load_rsa_public_key_from_pem(&b))
                .and_then(|pk| rsa_encrypt(&input_data, &pk)),
            AsymAlgo::Sm2 => read_text_file(pub_path)
                .and_then(|s| load_sm2_public_key_from_pem(&s))
                .and_then(|hex| sm2_encrypt(&input_data, &hex, self.asym_sm2_mode)),
            AsymAlgo::Ed25519 => unreachable!(),
        };
        match ct_res {
            Ok(ct) => {
                let ct_len = ct.len();
                self.asym_output = Self::format_output_bytes(&ct, self.asym_out_fmt);
                self.set_status(
                    format!(
                        "Encrypted with {} ({} -> {} bytes).",
                        self.asym_algo.as_str(),
                        input_data.len(),
                        ct_len
                    ),
                    StatusKind::Success,
                );
            }
            Err(e) => self.set_status(format!("Encryption error: {e}"), StatusKind::Error),
        }
    }

    fn asym_decrypt(&mut self) {
        if self.asym_algo == AsymAlgo::Ed25519 {
            self.set_status(
                "Ed25519 is signature-only and cannot decrypt.",
                StatusKind::Warning,
            );
            return;
        }
        let encoded = self.asym_input.trim();
        if encoded.is_empty() {
            self.set_status("Please enter ciphertext to decrypt.", StatusKind::Warning);
            return;
        }
        let ct = match self.asym_in_fmt {
            InputFormat::Hex => from_hex(encoded),
            InputFormat::Base64 | InputFormat::Text => from_base64(encoded),
        };
        let ct = match ct {
            Ok(d) => d,
            Err(e) => {
                self.set_status(format!("Decode error: {e}"), StatusKind::Error);
                return;
            }
        };
        let priv_path = self.asym_priv_path.trim();
        if !Path::new(priv_path).is_file() {
            self.set_status(
                format!("Private key file not found: {priv_path}"),
                StatusKind::Error,
            );
            return;
        }
        let pt_res = match self.asym_algo {
            AsymAlgo::Rsa => read_file(priv_path)
                .and_then(|b| load_rsa_private_key_from_pem(&b))
                .and_then(|sk| rsa_decrypt(&ct, &sk)),
            AsymAlgo::Sm2 => read_text_file(priv_path)
                .and_then(|s| load_sm2_private_key_from_pem(&s))
                .and_then(|hex| sm2_decrypt(&ct, &hex, self.asym_sm2_mode)),
            AsymAlgo::Ed25519 => unreachable!(),
        };
        match pt_res {
            Ok(pt) => {
                let pt_len = pt.len();
                self.asym_output = match String::from_utf8(pt) {
                    Ok(s) => s,
                    Err(e) => to_base64(e.as_bytes()),
                };
                self.set_status(
                    format!(
                        "Decrypted with {} ({} -> {} bytes).",
                        self.asym_algo.as_str(),
                        ct.len(),
                        pt_len
                    ),
                    StatusKind::Success,
                );
            }
            Err(e) => self.set_status(format!("Decryption error: {e}"), StatusKind::Error),
        }
    }

    fn asym_sign(&mut self) {
        let data = match Self::parse_input_bytes(&self.asym_input, self.asym_in_fmt) {
            Ok(d) => d,
            Err(e) => {
                self.set_status(e, StatusKind::Warning);
                return;
            }
        };
        let priv_path = self.asym_priv_path.trim();
        if !Path::new(priv_path).is_file() {
            self.set_status(
                format!("Private key file not found: {priv_path}"),
                StatusKind::Error,
            );
            return;
        }
        let sig_res = match self.asym_algo {
            AsymAlgo::Rsa => read_file(priv_path)
                .and_then(|b| load_rsa_private_key_from_pem(&b))
                .and_then(|sk| rsa_sign(&data, &sk))
                .map(|s| to_base64(&s)),
            AsymAlgo::Ed25519 => read_file(priv_path)
                .and_then(|b| load_ed25519_private_key_from_pem(&b))
                .map(|sk| to_base64(&ed25519_sign(&data, &sk))),
            AsymAlgo::Sm2 => read_text_file(priv_path)
                .and_then(|s| load_sm2_private_key_from_pem(&s))
                .and_then(|hex| sm2_sign(&data, &hex)),
        };
        match sig_res {
            Ok(out) => {
                self.asym_output = out;
                self.set_status(
                    format!("Signed with {}.", self.asym_algo.as_str()),
                    StatusKind::Success,
                );
            }
            Err(e) => self.set_status(format!("Sign error: {e}"), StatusKind::Error),
        }
    }

    fn asym_verify(&mut self) {
        let data = match Self::parse_input_bytes(&self.asym_input, self.asym_in_fmt) {
            Ok(d) => d,
            Err(e) => {
                self.set_status(e, StatusKind::Warning);
                return;
            }
        };
        let sig_text = self.asym_output.trim();
        if sig_text.is_empty() {
            self.set_status(
                "Please paste or generate a signature in the Output area to verify.",
                StatusKind::Warning,
            );
            return;
        }
        let pub_path = self.asym_pub_path.trim();
        if !Path::new(pub_path).is_file() {
            self.set_status(
                format!("Public key file not found: {pub_path}"),
                StatusKind::Error,
            );
            return;
        }
        let valid_res = match self.asym_algo {
            AsymAlgo::Rsa => read_file(pub_path)
                .and_then(|b| load_rsa_public_key_from_pem(&b))
                .and_then(|pk| from_base64(sig_text).map(|sig| rsa_verify(&data, &sig, &pk))),
            AsymAlgo::Ed25519 => read_file(pub_path)
                .and_then(|b| load_ed25519_public_key_from_pem(&b))
                .and_then(|pk| from_base64(sig_text).map(|sig| ed25519_verify(&data, &sig, &pk))),
            AsymAlgo::Sm2 => read_text_file(pub_path)
                .and_then(|s| load_sm2_public_key_from_pem(&s))
                .and_then(|hex| sm2_verify(&data, sig_text, &hex)),
        };
        match valid_res {
            Ok(true) => self.set_status("Signature is VALID.", StatusKind::Success),
            Ok(false) => self.set_status("Signature is INVALID.", StatusKind::Error),
            Err(e) => self.set_status(format!("Verification error: {e}"), StatusKind::Error),
        }
    }

    fn compute_hash(&mut self) {
        let trimmed = self.hash_input.trim();
        if trimmed.is_empty() {
            self.set_status("Please enter data to hash.", StatusKind::Warning);
            return;
        }
        let data = trimmed.as_bytes();
        let res = if self.hash_hmac_mode {
            let key_input = self.hash_hmac_key.trim();
            let key_bytes = if Path::new(key_input).is_file() {
                match read_file(key_input) {
                    Ok(b) => b,
                    Err(e) => {
                        self.set_status(e.to_string(), StatusKind::Error);
                        return;
                    }
                }
            } else {
                key_input.as_bytes().to_vec()
            };
            hmac_sign(data, &key_bytes, self.hash_algo.key())
                .map(|digest| (format!("HMAC-{}", self.hash_algo.label()), digest))
        } else if self.hash_algo == HashAlgo::Sm3Salt {
            let digest = sm3_salted_hash(data, self.hash_salt.as_bytes());
            Ok(("SM3+SALT".to_string(), digest))
        } else {
            hash_data(data, self.hash_algo.key())
                .map(|digest| (self.hash_algo.label().to_string(), digest))
        };

        match res {
            Ok((label, digest)) => {
                let preview: String = digest.chars().take(24).collect();
                self.hash_output = digest;
                self.set_status(format!("{label}: {preview}..."), StatusKind::Success);
            }
            Err(e) => self.set_status(format!("Hash error: {e}"), StatusKind::Error),
        }
    }

    fn encode_action(&mut self) {
        let text = self.enc_input.trim();
        if text.is_empty() {
            self.set_status("Please enter data to encode.", StatusKind::Warning);
            return;
        }
        self.enc_output = match self.enc_format {
            EncodeFormat::Base64 => to_base64(text.as_bytes()),
            EncodeFormat::Hex => to_hex(text.as_bytes()),
        };
        let label = match self.enc_format {
            EncodeFormat::Base64 => "Base64",
            EncodeFormat::Hex => "Hex",
        };
        self.set_status(
            format!("{label} encoded ({} bytes).", text.len()),
            StatusKind::Success,
        );
    }

    fn decode_action(&mut self) {
        let text = self.enc_input.trim();
        if text.is_empty() {
            self.set_status("Please enter data to decode.", StatusKind::Warning);
            return;
        }
        let decoded = match self.enc_format {
            EncodeFormat::Base64 => from_base64(text),
            EncodeFormat::Hex => from_hex(text),
        };
        match decoded {
            Ok(bytes) => {
                let len = bytes.len();
                self.enc_output = match String::from_utf8(bytes) {
                    Ok(s) => s,
                    Err(e) => {
                        let raw = e.into_bytes();
                        format!("[Binary data — {len} bytes]\n{}", to_hex(&raw))
                    }
                };
                self.set_status(format!("Decoded ({len} bytes)."), StatusKind::Success);
            }
            Err(e) => self.set_status(format!("Decode error: {e}"), StatusKind::Error),
        }
    }
}

impl eframe::App for CryptoApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let palette = ThemePalette::for_mode(self.theme_mode);

        // Left Sidebar Navigation
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(204.0)
            .frame(
                egui::Frame::new()
                    .fill(palette.sidebar)
                    .stroke(Stroke::new(1.0_f32, palette.border.gamma_multiply(0.45)))
                    .inner_margin(egui::Margin::symmetric(12, 14)),
            )
            .show(ctx, |ui| {
                // Brand Header
                ui.horizontal(|ui| {
                    let (icon_rect, _) =
                        ui.allocate_exact_size(egui::vec2(24.0, 24.0), egui::Sense::hover());
                    draw_icon(
                        ui.painter(),
                        icon_rect,
                        IconKind::ShieldLock,
                        palette.accent,
                    );
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Crypto Tool")
                                .size(15.0)
                                .strong()
                                .color(palette.foreground),
                        );
                        ui.label(
                            RichText::new(format!("v{} · Rust", env!("CARGO_PKG_VERSION")))
                                .size(11.0)
                                .color(palette.muted_fg),
                        );
                    });
                });

                ui.add_space(16.0);
                ui.label(
                    RichText::new("WORKSPACE")
                        .size(10.5)
                        .strong()
                        .color(palette.muted_fg),
                );
                ui.add_space(6.0);

                let nav_items = [
                    (
                        ActiveTab::Symmetric,
                        IconKind::Symmetric,
                        "Symmetric",
                        "AES · SM4 · ChaCha20",
                    ),
                    (
                        ActiveTab::Asymmetric,
                        IconKind::Asymmetric,
                        "Asymmetric",
                        "RSA · SM2 · Ed25519",
                    ),
                    (
                        ActiveTab::Hash,
                        IconKind::Hash,
                        "Hash & HMAC",
                        "SM3 · SHA · MD5",
                    ),
                    (
                        ActiveTab::Encode,
                        IconKind::Encode,
                        "Encode",
                        "Base64 · Hex",
                    ),
                ];

                for (tab, icon, title, subtitle) in nav_items {
                    let selected = self.active_tab == tab;
                    let fill = if selected {
                        palette.card
                    } else {
                        Color32::TRANSPARENT
                    };
                    let stroke = if selected {
                        Stroke::new(1.0_f32, palette.accent.gamma_multiply(0.8))
                    } else {
                        Stroke::NONE
                    };
                    let (rect, resp) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 44.0),
                        egui::Sense::click(),
                    );
                    let resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
                    if ui.is_rect_visible(rect) {
                        let bg = if selected {
                            fill
                        } else if resp.hovered() {
                            palette.input_bg.gamma_multiply(0.75)
                        } else {
                            fill
                        };
                        ui.painter().rect_filled(rect, 7.0, bg);
                        ui.painter()
                            .rect_stroke(rect, 7.0, stroke, egui::StrokeKind::Middle);

                        let icon_col = if selected {
                            palette.accent
                        } else {
                            palette.muted_fg
                        };
                        let icon_rect = egui::Rect::from_min_size(
                            egui::pos2(rect.min.x + 10.0, rect.center().y - 8.0),
                            egui::vec2(16.0, 16.0),
                        );
                        draw_icon(ui.painter(), icon_rect, icon, icon_col);

                        let text_x = rect.min.x + 34.0;
                        ui.painter().text(
                            egui::pos2(text_x, rect.min.y + 8.0),
                            egui::Align2::LEFT_TOP,
                            title,
                            egui::FontId::proportional(13.5),
                            if selected {
                                palette.foreground
                            } else {
                                palette.foreground.gamma_multiply(0.88)
                            },
                        );
                        ui.painter().text(
                            egui::pos2(text_x, rect.min.y + 25.0),
                            egui::Align2::LEFT_TOP,
                            subtitle,
                            egui::FontId::proportional(10.5),
                            palette.muted_fg,
                        );
                    }
                    if resp.clicked() {
                        self.active_tab = tab;
                    }
                    ui.add_space(4.0);
                }

                // Bottom Sidebar Controls
                ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
                    if ui
                        .link(
                            RichText::new("GitHub Repository")
                                .size(11.5)
                                .color(palette.info),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        let _ = open::that(GITHUB_URL);
                    }

                    ui.add_space(4.0);
                    if icon_button(
                        ui,
                        IconKind::Info,
                        "About",
                        palette.input_bg,
                        palette.foreground,
                        palette.border.gamma_multiply(0.6),
                    )
                    .clicked()
                    {
                        self.show_about = true;
                    }

                    ui.add_space(4.0);
                    let (theme_icon, theme_label) = match self.theme_mode {
                        ThemeMode::Dark => (IconKind::Sun, "Light Mode"),
                        ThemeMode::Light => (IconKind::Moon, "Dark Mode"),
                    };
                    if icon_button(
                        ui,
                        theme_icon,
                        theme_label,
                        palette.input_bg,
                        palette.foreground,
                        palette.border.gamma_multiply(0.6),
                    )
                    .clicked()
                    {
                        self.theme_mode = match self.theme_mode {
                            ThemeMode::Dark => ThemeMode::Light,
                            ThemeMode::Light => ThemeMode::Dark,
                        };
                        ThemePalette::for_mode(self.theme_mode).apply(ctx);
                    }
                });
            });

        // Bottom Status Bar
        egui::TopBottomPanel::bottom("status_bar")
            .exact_height(30.0)
            .frame(
                egui::Frame::new()
                    .fill(palette.sidebar)
                    .stroke(Stroke::new(1.0_f32, palette.border.gamma_multiply(0.45)))
                    .inner_margin(egui::Margin::symmetric(14, 5)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let status_col = palette.status_color(self.status_kind);
                    let icon_kind = match self.status_kind {
                        StatusKind::Success => IconKind::Check,
                        StatusKind::Warning | StatusKind::Error => IconKind::Alert,
                        StatusKind::Info => IconKind::Info,
                    };
                    let (icon_rect, _) =
                        ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                    draw_icon(ui.painter(), icon_rect, icon_kind, status_col);
                    ui.label(RichText::new(&self.status_msg).size(12.0).color(status_col));
                });
            });

        // Main Workspace
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(palette.background)
                    .inner_margin(egui::Margin::same(16)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| match self.active_tab {
                    ActiveTab::Symmetric => self.ui_symmetric(ui, &palette),
                    ActiveTab::Asymmetric => self.ui_asymmetric(ui, &palette),
                    ActiveTab::Hash => self.ui_hash(ui, &palette),
                    ActiveTab::Encode => self.ui_encode(ui, &palette),
                });
            });

        if self.show_about {
            self.ui_about_modal(ctx, &palette);
        }
    }
}

impl CryptoApp {
    fn ui_section_header(ui: &mut egui::Ui, palette: &ThemePalette, title: &str, subtitle: &str) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(title)
                        .size(18.0)
                        .strong()
                        .color(palette.foreground),
                );
                ui.label(RichText::new(subtitle).size(12.0).color(palette.muted_fg));
            });
        });
        ui.add_space(10.0);
    }

    fn ui_io_editor(
        ui: &mut egui::Ui,
        palette: &ThemePalette,
        title: &str,
        text: &mut String,
        rows: usize,
        toolbar_extra: impl FnOnce(&mut egui::Ui),
    ) {
        Self::card_frame(palette).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(title)
                        .size(13.0)
                        .strong()
                        .color(palette.foreground),
                );
                let lines = if text.is_empty() {
                    0
                } else {
                    text.split('\n').count()
                };
                ui.label(
                    RichText::new(format!("{} bytes · {} lines", text.len(), lines))
                        .size(11.0)
                        .color(palette.muted_fg),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    toolbar_extra(ui);
                });
            });
            ui.add_space(6.0);
            egui::ScrollArea::vertical()
                .id_salt(title)
                .max_height((rows as f32) * 18.0 + 16.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(text)
                            .font(egui::TextStyle::Monospace)
                            .desired_rows(rows)
                            .desired_width(f32::INFINITY)
                            .frame(true),
                    );
                });
        });
    }

    fn ui_symmetric(&mut self, ui: &mut egui::Ui, palette: &ThemePalette) {
        Self::ui_section_header(
            ui,
            palette,
            "Symmetric Encryption · 对称加解密",
            "AES-GCM / AES-CBC / SM4-CBC / SM4-ECB / ChaCha20-Poly1305",
        );

        // Configuration Card
        Self::card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Algorithm:").color(palette.muted_fg));
                egui::ComboBox::from_id_salt("sym_algo")
                    .selected_text(self.sym_algo.as_str())
                    .show_ui(ui, |ui| {
                        for algo in [
                            SymmetricAlgo::Sm4Ecb,
                            SymmetricAlgo::Sm4Cbc,
                            SymmetricAlgo::AesGcm,
                            SymmetricAlgo::AesCbc,
                            SymmetricAlgo::ChaCha20,
                        ] {
                            ui.selectable_value(&mut self.sym_algo, algo, algo.as_str());
                        }
                    });

                ui.add_space(12.0);
                ui.checkbox(&mut self.sym_use_pwd, "Password Mode (PBKDF2)");
                ui.add_space(12.0);
                ui.checkbox(&mut self.sym_line_mode, "Line-by-line (每行独立加解密)");
            });

            ui.add_space(8.0);
            if self.sym_use_pwd {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Password:").color(palette.muted_fg));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sym_password)
                            .password(true)
                            .desired_width(320.0)
                            .hint_text("Enter encryption/decryption password..."),
                    );
                });
            } else {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Key / File:").color(palette.muted_fg));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.sym_key)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(ui.available_width() - 210.0)
                            .hint_text("Key file path, hex, base64, or raw text..."),
                    );
                    if icon_button(
                        ui,
                        IconKind::FolderOpen,
                        "Browse",
                        palette.secondary,
                        palette.foreground,
                        palette.border,
                    )
                    .clicked()
                    {
                        if let Some(path) = rfd::FileDialog::new().pick_file() {
                            self.sym_key = path.display().to_string();
                        }
                    }
                    if icon_button(
                        ui,
                        IconKind::Sparkles,
                        "Generate",
                        palette.secondary,
                        palette.foreground,
                        palette.border,
                    )
                    .clicked()
                    {
                        self.sym_generate_key();
                    }
                });
            }
        });

        ui.add_space(10.0);

        // Input Card
        let mut load_in = false;
        let mut clear_in = false;
        let mut in_fmt = self.sym_in_fmt;
        Self::ui_io_editor(
            ui,
            palette,
            "Input (Plaintext / Ciphertext)",
            &mut self.sym_input,
            7,
            |ui| {
                if icon_button(
                    ui,
                    IconKind::Trash,
                    "Clear",
                    palette.secondary,
                    palette.foreground,
                    palette.border,
                )
                .clicked()
                {
                    clear_in = true;
                }
                if icon_button(
                    ui,
                    IconKind::FolderOpen,
                    "Open File",
                    palette.secondary,
                    palette.foreground,
                    palette.border,
                )
                .clicked()
                {
                    load_in = true;
                }
                ui.separator();
                ui.selectable_value(&mut in_fmt, InputFormat::Hex, "Hex");
                ui.selectable_value(&mut in_fmt, InputFormat::Base64, "Base64");
                ui.selectable_value(&mut in_fmt, InputFormat::Text, "Text");
                ui.label(RichText::new("Format:").size(11.5).color(palette.muted_fg));
            },
        );
        self.sym_in_fmt = in_fmt;
        if load_in {
            let mut buf = std::mem::take(&mut self.sym_input);
            self.load_file_into(&mut buf);
            self.sym_input = buf;
        }
        if clear_in {
            self.sym_input.clear();
        }

        ui.add_space(8.0);

        // Action Bar
        ui.horizontal_wrapped(|ui| {
            if icon_button(
                ui,
                IconKind::Play,
                "Encrypt",
                palette.accent,
                palette.on_accent,
                palette.accent,
            )
            .clicked()
            {
                self.sym_encrypt();
            }
            if icon_button(
                ui,
                IconKind::Unlock,
                "Decrypt",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                self.sym_decrypt();
            }
            if icon_button(
                ui,
                IconKind::Swap,
                "Swap",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                std::mem::swap(&mut self.sym_input, &mut self.sym_output);
                self.set_status("Swapped input and output.", StatusKind::Info);
            }
            ui.add_space(16.0);
            ui.label(RichText::new("Output Format:").color(palette.muted_fg));
            ui.selectable_value(&mut self.sym_out_fmt, OutputFormat::Hex, "Hex");
            ui.selectable_value(&mut self.sym_out_fmt, OutputFormat::Base64, "Base64");
        });

        ui.add_space(8.0);

        // Output Card
        let mut copy_out = false;
        let mut save_out = false;
        let mut clear_out = false;
        Self::ui_io_editor(ui, palette, "Output", &mut self.sym_output, 7, |ui| {
            if icon_button(
                ui,
                IconKind::Trash,
                "Clear",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                clear_out = true;
            }
            if icon_button(
                ui,
                IconKind::Save,
                "Save",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                save_out = true;
            }
            if icon_button(
                ui,
                IconKind::Copy,
                "Copy",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                copy_out = true;
            }
        });
        if copy_out {
            let txt = self.sym_output.clone();
            self.copy_text(&txt);
        }
        if save_out {
            let txt = self.sym_output.clone();
            self.save_text_file(&txt);
        }
        if clear_out {
            self.sym_output.clear();
        }
    }

    fn ui_asymmetric(&mut self, ui: &mut egui::Ui, palette: &ThemePalette) {
        Self::ui_section_header(
            ui,
            palette,
            "Asymmetric & Signatures · 非对称加解密与签名",
            "RSA-2048 (OAEP/PSS) · SM2 (GM/T 0003) · Ed25519",
        );

        Self::card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Algorithm:").color(palette.muted_fg));
                egui::ComboBox::from_id_salt("asym_algo")
                    .selected_text(self.asym_algo.as_str())
                    .show_ui(ui, |ui| {
                        for a in [AsymAlgo::Rsa, AsymAlgo::Sm2, AsymAlgo::Ed25519] {
                            ui.selectable_value(&mut self.asym_algo, a, a.as_str());
                        }
                    });

                if self.asym_algo == AsymAlgo::Sm2 {
                    ui.add_space(12.0);
                    ui.label(RichText::new("Cipher Mode:").color(palette.muted_fg));
                    ui.selectable_value(&mut self.asym_sm2_mode, Sm2Mode::C1C2C3, "C1C2C3");
                    ui.selectable_value(&mut self.asym_sm2_mode, Sm2Mode::C1C3C2, "C1C3C2");
                }

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if icon_button(
                        ui,
                        IconKind::Sparkles,
                        "Generate Key Pair",
                        palette.secondary,
                        palette.foreground,
                        palette.border,
                    )
                    .clicked()
                    {
                        self.asym_generate_keypair();
                    }
                });
            });

            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Public Key: ").color(palette.muted_fg));
                ui.add(
                    egui::TextEdit::singleline(&mut self.asym_pub_path)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(ui.available_width() - 105.0)
                        .hint_text("Path to public key (.pem / .key)..."),
                );
                if icon_button(
                    ui,
                    IconKind::FolderOpen,
                    "Browse",
                    palette.secondary,
                    palette.foreground,
                    palette.border,
                )
                .clicked()
                {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        self.asym_pub_path = p.display().to_string();
                    }
                }
            });

            ui.horizontal(|ui| {
                ui.label(RichText::new("Private Key:").color(palette.muted_fg));
                ui.add(
                    egui::TextEdit::singleline(&mut self.asym_priv_path)
                        .font(egui::TextStyle::Monospace)
                        .desired_width(ui.available_width() - 105.0)
                        .hint_text("Path to private key (.pem / .key)..."),
                );
                if icon_button(
                    ui,
                    IconKind::FolderOpen,
                    "Browse",
                    palette.secondary,
                    palette.foreground,
                    palette.border,
                )
                .clicked()
                {
                    if let Some(p) = rfd::FileDialog::new().pick_file() {
                        self.asym_priv_path = p.display().to_string();
                    }
                }
            });
        });

        ui.add_space(10.0);

        let mut load_in = false;
        let mut clear_in = false;
        let mut in_fmt = self.asym_in_fmt;
        Self::ui_io_editor(ui, palette, "Input", &mut self.asym_input, 6, |ui| {
            if icon_button(
                ui,
                IconKind::Trash,
                "Clear",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                clear_in = true;
            }
            if icon_button(
                ui,
                IconKind::FolderOpen,
                "Open File",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                load_in = true;
            }
            ui.separator();
            ui.selectable_value(&mut in_fmt, InputFormat::Hex, "Hex");
            ui.selectable_value(&mut in_fmt, InputFormat::Base64, "Base64");
            ui.selectable_value(&mut in_fmt, InputFormat::Text, "Text");
            ui.label(RichText::new("Format:").size(11.5).color(palette.muted_fg));
        });
        self.asym_in_fmt = in_fmt;
        if load_in {
            let mut buf = std::mem::take(&mut self.asym_input);
            self.load_file_into(&mut buf);
            self.asym_input = buf;
        }
        if clear_in {
            self.asym_input.clear();
        }

        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            if icon_button(
                ui,
                IconKind::Play,
                "Encrypt",
                palette.accent,
                palette.on_accent,
                palette.accent,
            )
            .clicked()
            {
                self.asym_encrypt();
            }
            if icon_button(
                ui,
                IconKind::Unlock,
                "Decrypt",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                self.asym_decrypt();
            }
            if icon_button(
                ui,
                IconKind::Sign,
                "Sign",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                self.asym_sign();
            }
            if icon_button(
                ui,
                IconKind::Check,
                "Verify",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                self.asym_verify();
            }
            if icon_button(
                ui,
                IconKind::Swap,
                "Swap",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                std::mem::swap(&mut self.asym_input, &mut self.asym_output);
                self.set_status("Swapped input and output.", StatusKind::Info);
            }
            ui.add_space(12.0);
            ui.label(RichText::new("Output Format:").color(palette.muted_fg));
            ui.selectable_value(&mut self.asym_out_fmt, OutputFormat::Base64, "Base64");
            ui.selectable_value(&mut self.asym_out_fmt, OutputFormat::Hex, "Hex");
        });

        ui.add_space(8.0);

        let mut copy_out = false;
        let mut save_out = false;
        let mut clear_out = false;
        Self::ui_io_editor(
            ui,
            palette,
            "Output / Signature",
            &mut self.asym_output,
            6,
            |ui| {
                if icon_button(
                    ui,
                    IconKind::Trash,
                    "Clear",
                    palette.secondary,
                    palette.foreground,
                    palette.border,
                )
                .clicked()
                {
                    clear_out = true;
                }
                if icon_button(
                    ui,
                    IconKind::Save,
                    "Save",
                    palette.secondary,
                    palette.foreground,
                    palette.border,
                )
                .clicked()
                {
                    save_out = true;
                }
                if icon_button(
                    ui,
                    IconKind::Copy,
                    "Copy",
                    palette.secondary,
                    palette.foreground,
                    palette.border,
                )
                .clicked()
                {
                    copy_out = true;
                }
            },
        );
        if copy_out {
            let txt = self.asym_output.clone();
            self.copy_text(&txt);
        }
        if save_out {
            let txt = self.asym_output.clone();
            self.save_text_file(&txt);
        }
        if clear_out {
            self.asym_output.clear();
        }
    }

    fn ui_hash(&mut self, ui: &mut egui::Ui, palette: &ThemePalette) {
        Self::ui_section_header(
            ui,
            palette,
            "Hash & HMAC · 摘要与消息认证",
            "SM3 · SM3+SALT (NationalSecret3) · SHA-256/384/512 · MD5 · HMAC",
        );

        Self::card_frame(palette).show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new("Algorithm:").color(palette.muted_fg));
                let prev_algo = self.hash_algo;
                egui::ComboBox::from_id_salt("hash_algo")
                    .selected_text(self.hash_algo.label())
                    .show_ui(ui, |ui| {
                        for a in [
                            HashAlgo::Sm3,
                            HashAlgo::Sm3Salt,
                            HashAlgo::Md5,
                            HashAlgo::Sha1,
                            HashAlgo::Sha256,
                            HashAlgo::Sha384,
                            HashAlgo::Sha512,
                        ] {
                            ui.selectable_value(&mut self.hash_algo, a, a.label());
                        }
                    });
                if self.hash_algo != prev_algo && self.hash_algo == HashAlgo::Sm3Salt {
                    self.hash_hmac_mode = false;
                }

                ui.add_space(12.0);
                let prev_hmac = self.hash_hmac_mode;
                ui.checkbox(&mut self.hash_hmac_mode, "HMAC Mode");
                if self.hash_hmac_mode && !prev_hmac && self.hash_algo == HashAlgo::Sm3Salt {
                    self.hash_algo = HashAlgo::Sm3;
                }
            });

            if self.hash_hmac_mode {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("HMAC Key:").color(palette.muted_fg));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.hash_hmac_key)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(ui.available_width() - 105.0)
                            .hint_text("Secret key string or file path..."),
                    );
                    if icon_button(
                        ui,
                        IconKind::FolderOpen,
                        "Browse",
                        palette.secondary,
                        palette.foreground,
                        palette.border,
                    )
                    .clicked()
                    {
                        if let Some(p) = rfd::FileDialog::new().pick_file() {
                            self.hash_hmac_key = p.display().to_string();
                        }
                    }
                });
            } else if self.hash_algo == HashAlgo::Sm3Salt {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Salt:").color(palette.muted_fg));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.hash_salt)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(300.0)
                            .hint_text("Prepended salt (SM3(salt + data))"),
                    );
                    ui.label(
                        RichText::new("SM3(salt + data)")
                            .size(11.5)
                            .color(palette.muted_fg),
                    );
                });
            }
        });

        ui.add_space(10.0);

        let mut load_in = false;
        let mut clear_in = false;
        Self::ui_io_editor(ui, palette, "Input Data", &mut self.hash_input, 7, |ui| {
            if icon_button(
                ui,
                IconKind::Trash,
                "Clear",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                clear_in = true;
            }
            if icon_button(
                ui,
                IconKind::FolderOpen,
                "Open File",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                load_in = true;
            }
        });
        if load_in {
            let mut buf = std::mem::take(&mut self.hash_input);
            self.load_file_into(&mut buf);
            self.hash_input = buf;
        }
        if clear_in {
            self.hash_input.clear();
        }

        ui.add_space(8.0);

        ui.horizontal(|ui| {
            if icon_button(
                ui,
                IconKind::Play,
                "Compute",
                palette.accent,
                palette.on_accent,
                palette.accent,
            )
            .clicked()
            {
                self.compute_hash();
            }
            if icon_button(
                ui,
                IconKind::Copy,
                "Copy Digest",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                let txt = self.hash_output.clone();
                self.copy_text(&txt);
            }
            if icon_button(
                ui,
                IconKind::Trash,
                "Clear Digest",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                self.hash_output.clear();
            }
        });

        ui.add_space(8.0);

        Self::ui_io_editor(ui, palette, "Digest", &mut self.hash_output, 4, |_| {});
    }

    fn ui_encode(&mut self, ui: &mut egui::Ui, palette: &ThemePalette) {
        Self::ui_section_header(
            ui,
            palette,
            "Encoding · 编码转换",
            "URL-safe Base64 & Lowercase Hex encoding / decoding",
        );

        Self::card_frame(palette).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Format:").color(palette.muted_fg));
                ui.selectable_value(&mut self.enc_format, EncodeFormat::Base64, "Base64");
                ui.selectable_value(&mut self.enc_format, EncodeFormat::Hex, "Hex");
            });
        });

        ui.add_space(10.0);

        let mut load_in = false;
        let mut clear_in = false;
        Self::ui_io_editor(ui, palette, "Input", &mut self.enc_input, 7, |ui| {
            if icon_button(
                ui,
                IconKind::Trash,
                "Clear",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                clear_in = true;
            }
            if icon_button(
                ui,
                IconKind::FolderOpen,
                "Open File",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                load_in = true;
            }
        });
        if load_in {
            let mut buf = std::mem::take(&mut self.enc_input);
            self.load_file_into(&mut buf);
            self.enc_input = buf;
        }
        if clear_in {
            self.enc_input.clear();
        }

        ui.add_space(8.0);

        ui.horizontal(|ui| {
            if icon_button(
                ui,
                IconKind::Play,
                "Encode",
                palette.accent,
                palette.on_accent,
                palette.accent,
            )
            .clicked()
            {
                self.encode_action();
            }
            if icon_button(
                ui,
                IconKind::Unlock,
                "Decode",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                self.decode_action();
            }
            if icon_button(
                ui,
                IconKind::Swap,
                "Swap",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                std::mem::swap(&mut self.enc_input, &mut self.enc_output);
                self.set_status("Swapped input and output.", StatusKind::Info);
            }
            if icon_button(
                ui,
                IconKind::Trash,
                "Clear Both",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                self.enc_input.clear();
                self.enc_output.clear();
            }
        });

        ui.add_space(8.0);

        let mut copy_out = false;
        let mut save_out = false;
        Self::ui_io_editor(ui, palette, "Output", &mut self.enc_output, 7, |ui| {
            if icon_button(
                ui,
                IconKind::Save,
                "Save",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                save_out = true;
            }
            if icon_button(
                ui,
                IconKind::Copy,
                "Copy",
                palette.secondary,
                palette.foreground,
                palette.border,
            )
            .clicked()
            {
                copy_out = true;
            }
        });
        if copy_out {
            let txt = self.enc_output.clone();
            self.copy_text(&txt);
        }
        if save_out {
            let txt = self.enc_output.clone();
            self.save_text_file(&txt);
        }
    }

    fn ui_about_modal(&mut self, ctx: &egui::Context, palette: &ThemePalette) {
        let mut open = self.show_about;
        egui::Window::new("About Crypto Tool")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_min_width(340.0);
                ui.label(
                    RichText::new(format!(
                        "Crypto Tool — 加解密工具箱  v{}",
                        env!("CARGO_PKG_VERSION")
                    ))
                    .size(15.0)
                    .strong()
                    .color(palette.foreground),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(
                        "Pure-Rust encryption, hashing, and signing utility supporting\n\
                         AES, SM2, SM3, SM4, RSA, Ed25519, ChaCha20, SHA, HMAC, and Base64/Hex.",
                    )
                    .size(12.5)
                    .color(palette.muted_fg),
                );
                ui.add_space(8.0);
                ui.label("Author:  WU GUOHAI");
                ui.label("License: MIT");
                ui.add_space(6.0);
                if ui
                    .link(RichText::new(GITHUB_URL).color(palette.info))
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .clicked()
                {
                    let _ = open::that(GITHUB_URL);
                }
            });
        self.show_about = open;
    }
}
