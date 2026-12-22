//! Command line: list / install / update / uninstall / rollback (see README).
use crate::*;

mod preview;

fn preview_usage() -> &'static str {
    t!("Usage: plugin-launcher install <plugin>...|all --dry-run --json", "Usage: plugin-launcher install <plugin>...|all --dry-run --json", tw: "用法：plugin-launcher install <外掛程式>...|all --dry-run --json")
}

fn plugin_index(name: &str) -> Option<usize> {
    PLUGINS.iter().position(|p| p.name == name)
}

fn install_indices<'a>(names: &[&'a str]) -> Result<Vec<usize>, &'a str> {
    install_order(names, || ready().filter(|&i| selected_by_default(PLUGINS[i].name, false)), plugin_index)
}

fn unknown_plugin(n: &str) -> String {
    tf!("неизвестный плагин: {n}", "unknown plugin: {n}", ja: "不明なプラグイン: {n}", pt: "plugin desconhecido: {n}", zh: "未知插件：{n}", es: "plugin desconocido: {n}", de: "unbekanntes Plugin: {n}", fr: "composant inconnu : {n}", tr: "bilinmeyen plugin(sanırım): {n}", tw: "未知的外掛程式：{n}")
}

fn install_preview(args: Result<Vec<&str>, ()>) -> i32 {
    let Ok(names) = args else {
        eprintln!("{}", preview_usage());
        return 2;
    };
    let indices = match install_indices(&names) {
        Ok(indices) => indices,
        Err(name) => {
            eprintln!("{}", unknown_plugin(name));
            return 2;
        }
    };

    let document = preview::json(indices.into_iter().map(|i| {
        let plugin = &PLUGINS[i];
        let warning = if plugin.actions.is_some() { plugin.warn.get() } else { plugin.desc.get() };
        (plugin.name, warning)
    }));
    let mut stdout = std::io::stdout().lock();
    match writeln!(stdout, "{document}").and_then(|_| stdout.flush()) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{}", winrust_common::tf!("Could not write the install preview: {error}", "Could not write the install preview: {error}", tw: "無法輸出安裝預覽：{error}"));
            1
        }
    }
}

// ---------- command line ----------
//
//   plugin-launcher list
//   plugin-launcher install <plugin>... --yes   (several names, or `all` for the defaults; without --yes it only prints warnings)
//   plugin-launcher uninstall <plugin>
//   plugin-launcher rollback --yes
//   plugin-launcher try [minutes]           (the bar for a while from a temporary folder, then everything as it was)
//   plugin-launcher autoupdate               (what the WinRust-update task runs as SYSTEM: src/update)
// Exit code 0 = done, 1 = failed, 2 = bad arguments or --yes missing. Run it from an elevated terminal: the manifest
// demands admin, and from a normal one Windows opens a separate elevated console whose output is lost.

pub(crate) fn cli(args: &[String]) -> i32 {
    // A windows-subsystem exe has no console of its own: use stdout if the caller redirected it (pipe, file),
    // else attach to the parent's console and write to it directly.
    let stdout_available = || {
        let output = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
        !output.is_null() && output != INVALID_HANDLE_VALUE
    };
    let redirected = stdout_available();
    if let Some(args) = preview::install_args(args) {
        if !redirected {
            unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
            if !stdout_available() {
                return 1;
            }
        }
        return install_preview(args);
    }
    let mut out: Box<dyn Write> = if redirected {
        Box::new(std::io::stdout())
    } else {
        unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
        winrust_common::utf8_console();
        fs::OpenOptions::new().write(true).open("CONOUT$").map_or_else(|_| Box::new(std::io::sink()) as Box<dyn Write>, |f| Box::new(f))
    };
    let mut say = |s: &str| {
        let _ = writeln!(out, "{s}");
    };
    let yes = args.iter().any(|a| a == "--yes");
    // `--lang zh` (or `--lang=zh`) also switches the interface language, so one elevated command installs and enables
    // it: the components restarted below read lang.txt and start in it.
    let lang_arg = args.iter().enumerate().find_map(|(i, a)| match a.strip_prefix("--lang=") {
        Some(v) => Some(v.to_string()),
        None if a == "--lang" => args.get(i + 1).cloned(),
        None => None,
    });
    let mut words: Vec<&str> = Vec::new();
    let mut skip = false;
    for a in args {
        if skip {
            skip = false;
        } else if a == "--yes" || a.starts_with("--lang=") {
            continue;
        } else if a == "--lang" {
            skip = true;
        } else {
            words.push(a);
        }
    }
    if let Some(code) = &lang_arg {
        let l = i18n::Lang::parse(code);
        i18n::set_lang(l);
        say(&tf!("Язык: {}", "Language: {}", ja: "言語: {}", pt: "Idioma: {}", zh: "语言：{}", es: "Idioma: {}", de: "Sprache: {}", fr: "Langue : {}", tr: "Dil: {}", tw: "語言：{}", ko: "언어: {}", l.name()));
    }
    let usage = t!("использование: plugin-launcher list | install <плагин>...|all --yes | update <плагин>|all | uninstall <плагин> | rollback --yes | try [минут] [--lang en|ru|ja|pt|zh|cs|es|de|fr|tr|zh-TW|ko]", "usage: plugin-launcher list | install <plugin>...|all --yes | update <plugin>|all | uninstall <plugin> | rollback --yes | try [minutes] [--lang en|ru|ja|pt|zh|cs|es|de|fr|tr|zh-TW|ko]", ja: "使い方: plugin-launcher list | install <プラグイン>...|all --yes | update <プラグイン>|all | uninstall <プラグイン> | rollback --yes [--lang en|ru|ja|pt|zh|cs|es|de|fr|tr|zh-TW|ko]", pt: "uso: plugin-launcher list | install <plugin>...|all --yes | update <plugin>|all | uninstall <plugin> | rollback --yes [--lang en|ru|ja|pt|zh|cs|es|de|fr|tr|zh-TW|ko]", zh: "用法：plugin-launcher list | install <插件>...|all --yes | update <插件>|all | uninstall <插件> | rollback --yes [--lang en|ru|ja|pt|zh|cs|es|de|fr|tr|zh-TW|ko]", es: "uso: plugin-launcher list | install <plugin>...|all --yes | update <plugin>|all | uninstall <plugin> | rollback --yes | try [minutos] [--lang en|ru|ja|pt|zh|cs|es]", de: "Verwendung: plugin-launcher list | install <Plugin>...|all --yes | update <Plugin>|all | uninstall <Plugin> | rollback --yes | try [Minuten] [--lang en|ru|ja|pt|zh|de]", tw: "用法：plugin-launcher list | install <外掛程式>...|all --yes | update <外掛程式>|all | uninstall <外掛程式> | rollback --yes | try [分鐘] [--lang en|ru|ja|pt|zh|cs|es|de|fr|tr|zh-TW|ko]");
    let result = match words.as_slice() {
        ["list"] => {
            for p in PLUGINS {
                say(&format!("{:<16}{}", p.name, if p.actions.is_none() { t!("заглушка", "stub", ja: "未実装", pt: "esboço", zh: "占位", es: "provisional", de: "Platzhalter", fr: "non implémenté", tw: "預留位置") } else if (p.installed)() { t!("установлен", "installed", ja: "インストール済み", pt: "instalado", zh: "已安装", es: "instalado", de: "installiert", fr: "installé", tr: "yüklendi", tw: "已安裝") } else { t!("не установлен", "not installed", ja: "未インストール", pt: "não instalado", zh: "未安装", es: "no instalado", de: "nicht installiert", fr: "non installé", tr: "yüklenmedi", tw: "未安裝") }));
            }
            return 0;
        }
        ["install", names @ ..] if !names.is_empty() => {
            let idx = match install_indices(names) {
                Ok(indices) => indices,
                Err(name) => return { say(&unknown_plugin(name)); 2 },
            };
            if !yes {
                for &i in &idx {
                    say(&format!("{}: {}", PLUGINS[i].name, PLUGINS[i].warn.get()));
                }
                return { say(t!("Ничего не изменено. Повторите с --yes, чтобы установить.", "Nothing changed. Repeat with --yes to install.", ja: "何も変更していません。--yes を付けてやり直してください。", pt: "Nada foi alterado. Repita com --yes para instalar.", zh: "没有任何更改。请加上 --yes 重新执行以安装。", es: "No se cambió nada. Repite con --yes para instalar.", de: "Nichts geändert. Zum Installieren mit --yes wiederholen.", fr: "Aucune modification. Relancez avec --yes pour installer.", tr: "Hiçbirşey değişikliğe uğramadı Lütfen indirmeyi --yes yazarak tekrar deneyin.", tw: "沒有任何變更。請加上 --yes 重新執行以安裝。")); 2 };
            }
            // one that fails or is already there does not stop the rest
            let mut failed = false;
            for i in idx {
                if (PLUGINS[i].installed)() {
                    say(&tf!("{} уже установлен", "{} is already installed", ja: "{} はインストール済みです", pt: "{} já está instalado", zh: "{} 已经安装", es: "{} ya está instalado", de: "{} ist bereits installiert", fr: "{} est déjà installé", tr: "{} zaten inik aslanım", tw: "{} 已經安裝", PLUGINS[i].name));
                    continue;
                }
                match install_plugin(i) {
                    Ok(m) => say(&m),
                    Err(e) => {
                        failed = true;
                        say(&tf!("ошибка: {0}: {1}", "error: {0}: {1}", ja: "エラー: {0}: {1}", pt: "erro: {0}: {1}", zh: "错误：{0}：{1}", de: "Fehler: {0}: {1}", fr: "erreur : {0} : {1}", tr: "hata: {0}: {1}", tw: "錯誤：{0}：{1}", PLUGINS[i].name, e));
                    }
                }
            }
            return if failed { 1 } else { 0 };
        }
        // every installed bulk plugin in table order (one UAC prompt for all); extras like purge/debloat are skipped
        ["update", "all"] => {
            let mut failed = false;
            for i in updatable_all((0..PLUGINS.len()).map(|i| (i, PLUGINS[i].actions.is_some(), PLUGINS[i].bulk, (PLUGINS[i].installed)()))) {
                match install_plugin(i) {
                    Ok(m) => say(&m),
                    Err(e) => {
                        failed = true;
                        say(&tf!("ошибка: {0}: {1}", "error: {0}: {1}", ja: "エラー: {0}: {1}", pt: "erro: {0}: {1}", zh: "错误：{0}：{1}", de: "Fehler: {0}: {1}", fr: "erreur : {0} : {1}", tr: "hata: {0}: {1}", tw: "錯誤：{0}：{1}", PLUGINS[i].name, e));
                    }
                }
            }
            return if failed { 1 } else { 0 };
        }
        ["update", n] => match plugin_index(n) {
            None => return { say(&tf!("неизвестный плагин: {n}", "unknown plugin: {n}", ja: "不明なプラグイン: {n}", pt: "plugin desconhecido: {n}", zh: "未知插件：{n}", es: "plugin desconocido: {n}", de: "unbekanntes Plugin: {n}", fr: "composant inconnu : {n}", tr: "bilinmeyen plugin(sanırım): {n}", tw: "未知的外掛程式：{n}")); 2 },
            Some(i) if !(PLUGINS[i].installed)() => return { say(&tf!("{n} не установлен (используйте install)", "{n} is not installed (use install)", ja: "{n} はインストールされていません (install を使用してください)", pt: "{n} não está instalado (use install)", zh: "{n} 未安装（请使用 install）", es: "{n} no está instalado (usa install)", de: "{n} ist nicht installiert (install verwenden)", fr: "{n} n’est pas installé (utilisez install)", tr: "{n} inik değil (indirmeyi kullansana :( )", tw: "{n} 尚未安裝（請使用 install）")); 2 },
            Some(i) => match update_action(n, PLUGINS[i].bulk, yes) {
                UpdateAction::Confirm => {
                    say(&format!("{}: {}", PLUGINS[i].name, PLUGINS[i].warn.get()));
                    return { say(t!("Ничего не изменено. Повторите с --yes, чтобы обновить.", "Nothing changed. Repeat with --yes to update.", ja: "何も変更していません。--yes を付けてやり直してください。", pt: "Nada foi alterado. Repita com --yes para atualizar.", zh: "没有任何更改。请加上 --yes 重新执行以更新。", es: "No se cambió nada. Repite con --yes para actualizar.", de: "Nichts geändert. Zum Aktualisieren mit --yes wiederholen.", fr: "Aucune modification. Relancez avec --yes pour mettre à jour.", tr: "Hiçbir şey değiştirilmedi. Güncellemek için --yes ile tekrar deneyin.", tw: "沒有任何變更。請加上 --yes 重新執行以更新。")); 2 };
                }
                UpdateAction::RefreshPurge => tool_install("purge.exe", &pu_dir(), None).map(|_| n.to_string()),
                UpdateAction::RefreshDebloat => tool_install("debloat.exe", &db_dir(), None).map(|_| n.to_string()),
                UpdateAction::Install => install_plugin(i),
            },
        },
        ["uninstall", n] => match plugin_index(n) {
            None => return { say(&tf!("неизвестный плагин: {n}", "unknown plugin: {n}", ja: "不明なプラグイン: {n}", pt: "plugin desconhecido: {n}", zh: "未知插件：{n}", es: "plugin desconocido: {n}", de: "unbekanntes Plugin: {n}", fr: "composant inconnu : {n}", tr: "bilinmeyen plugin(sanırım): {n}", tw: "未知的外掛程式：{n}")); 2 },
            Some(i) if !(PLUGINS[i].installed)() && !leftovers(n) => return { say(&tf!("{n} не установлен", "{n} is not installed", ja: "{n} はインストールされていません", pt: "{n} não está instalado", zh: "{n} 未安装", es: "{n} no está instalado", de: "{n} ist nicht installiert", fr: "{n} n’est pas installé", tr: "{n} inik değil", tw: "{n} 尚未安裝")); 0 },
            Some(i) => uninstall_plugin(i),
        },
        ["autoupdate"] => autoupdate(None),
        ["autoupdate", "apply"] => autoupdate_apply(),
        // Settings > About > Check for updates: the answer in a box, the caller has no console
        ["autoupdate", "now"] => {
            let r = manual_check(|new| {
                let old = current();
                let prompt = tf!("Установить WinRust {new} вместо {old}? Локальные изменения будут заменены.", "Install WinRust {new} over {old}? This replaces local builds.", tw: "要將 WinRust 從 {old} 更新到 {new} 嗎？更新會覆蓋目前的客製版本。");
                unsafe { MessageBoxW(std::ptr::null_mut(), wide(&prompt).as_ptr(), wide("WinRust").as_ptr(), MB_YESNO | MB_DEFBUTTON2 | MB_ICONQUESTION) == IDYES }
            });
            let text = match &r {
                Ok(m) if m.is_empty() => t!("Всё актуально", "Up to date", ja: "最新です", pt: "Atualizado", zh: "已是最新", es: "Al día", de: "Auf dem neuesten Stand", fr: "À jour", tr: "Güncel", tw: "已是最新版本", ko: "최신 상태입니다").to_string(),
                Ok(m) | Err(m) => m.clone(),
            };
            let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
            let icon = if r.is_ok() { MB_ICONINFORMATION } else { MB_ICONWARNING };
            unsafe { MessageBoxW(std::ptr::null_mut(), wide(&text).as_ptr(), wide("WinRust").as_ptr(), icon) };
            r
        }
        ["autoupdate", "on"] => set_autoupdate(true),
        ["autoupdate", "off"] => set_autoupdate(false),
        // Hybrid auto-update sandbox: `WinRust.exe autoupdate --root <PATH> [--manifest-url <URL>] [--simulate-crash]`
        ["autoupdate", rest @ ..] if rest.iter().any(|a| *a == "--root" || a.starts_with("--manifest-url") || *a == "--simulate-crash") => {
            let (mut root, mut manifest_url, mut simulate_crash) = (None::<String>, None::<String>, false);
            let mut i = 0;
            while i < rest.len() {
                match rest[i] {
                    "--root" => {
                        root = rest.get(i + 1).map(|s| (*s).to_string());
                        i += 2;
                    }
                    "--manifest-url" => {
                        manifest_url = rest.get(i + 1).map(|s| (*s).to_string());
                        i += 2;
                    }
                    "--simulate-crash" => {
                        simulate_crash = true;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            match root {
                Some(root) => hybrid_run(&HybridOptions { root: PathBuf::from(root), manifest_url, simulate_crash }),
                None => Err("--root <PATH> is required".to_string()),
            }
        }
        ["try", rest @ ..] if rest.len() <= 1 => match minutes(rest.first().copied()) {
            Some(m) => trial(m),
            None => return { say(usage); 2 },
        },
        ["rollback"] if yes => rollback(),
        ["rollback"] => return { say(t!("Удаляет все установленные плагины. Повторите с --yes.", "Removes every installed plugin. Repeat with --yes.", ja: "インストール済みのプラグインをすべて削除します。--yes を付けてやり直してください。", pt: "Remove todos os plugins instalados. Repita com --yes.", zh: "会移除所有已安装的插件。请加上 --yes 重新执行。", es: "Quita todos los plugins instalados. Repite con --yes para instalar.", de: "Entfernt jedes installierte Plugin. Mit --yes wiederholen.", fr: "Supprime tous les composants installés. Relancez avec --yes.", tr: "Bütün pluginler yok olacak emin misin?. Eminsen --yes yaz", tw: "將移除所有已安裝的外掛程式。請加上 --yes 重新執行。")); 2 },
        _ => return { say(usage); say(preview_usage()); 2 },
    };
    match result {
        Ok(m) => { say(&m); 0 }
        Err(e) => { say(&tf!("ошибка: {e}", "error: {e}", ja: "エラー: {e}", pt: "erro: {e}", zh: "错误：{e}", de: "Fehler: {e}", fr: "erreur : {e}", tr: "hata: {e}", tw: "錯誤：{e}")); 1 }
    }
}
