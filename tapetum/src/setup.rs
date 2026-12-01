//! `setup`: connect an AI agent to tapetum in one command. The agent's own
//! command line registers the MCP server (it owns the format of its
//! configuration), and the skill that says which tool answers which question
//! is written where the agent reads its skills.

use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The skill, as the repository ships it.
const SKILL: &str = include_str!("../../skills/tapetum/SKILL.md");

/// An agent tapetum knows how to connect.
pub struct Agent {
    /// What its command is called.
    pub id: &'static str,
    /// Its name for a person.
    pub name: &'static str,
    /// The directory, under the user's home or under a project, where it
    /// reads a skill.
    pub skills: [&'static str; 2],
    /// It keeps a server in the settings of the directory it is in, only:
    /// its skill is written there too.
    pub in_project: bool,
}

pub const AGENTS: &[Agent] = &[
    Agent { id: "claude", name: "Claude Code", skills: [".claude", "skills"], in_project: false },
    Agent { id: "codex", name: "Codex", skills: [".agents", "skills"], in_project: false },
    Agent { id: "gemini", name: "Gemini CLI", skills: [".gemini", "skills"], in_project: true },
];

/// What happened with one agent.
#[derive(Serialize)]
pub struct Outcome {
    pub agent: &'static str,
    /// Its program as it was found on the `PATH`; empty when it is not installed.
    pub program: String,
    /// The words run, or that would be.
    pub command: Vec<String>,
    /// `connected`, `connected again`, `already connected`, `not installed`,
    /// `failed`, or — `--dry-run` — `would connect`.
    pub status: String,
    /// What its command said.
    pub said: String,
    /// Where the skill was written; empty when it was not.
    pub skill: String,
}

impl Agent {
    /// The words that register tapetum's server with it.
    pub fn command(&self, exe: &Path, project: bool) -> Vec<String> {
        // (Claude Code keeps a server for all the user's work, or for one project)
        let mut words: Vec<String> = match self.id {
            "claude" => vec!["mcp", "add", "-s", Self::scope(project), "tapetum", "--"],
            "codex" => vec!["mcp", "add", "tapetum", "--"],
            _ => vec!["mcp", "add", "tapetum"],
        }.into_iter().map(str::to_string).collect();
        words.extend([exe.to_string_lossy().into_owned(), "mcp".to_string()]);
        words
    }

    /// The words that forget tapetum's server, to register it again.
    pub fn forget(&self, project: bool) -> Vec<String> {
        let words = if self.id == "claude" { vec!["mcp", "remove", "-s", Self::scope(project), "tapetum"] } else { vec!["mcp", "remove", "tapetum"] };
        words.into_iter().map(str::to_string).collect()
    }

    /// What Claude Code calls the place it keeps a server in.
    fn scope(project: bool) -> &'static str {
        if project { "project" } else { "user" }
    }

    /// Where its skill is: in the project's directory, or under the user's home.
    pub fn skill(&self, project: bool) -> Result<PathBuf, String> {
        let root = if project || self.in_project { std::env::current_dir().map_err(|e| format!("the current directory: {e}")) } else { home() };
        Ok(root?.join(self.skills[0]).join(self.skills[1]).join("tapetum").join("SKILL.md"))
    }
}

/// The agent called `id`.
pub fn agent(id: &str) -> Result<&'static Agent, String> {
    AGENTS.iter().find(|a| a.id == id)
        .ok_or_else(|| format!("unknown agent `{id}`: {}", AGENTS.iter().map(|a| a.id).collect::<Vec<_>>().join(", ")))
}

/// The user's home directory.
fn home() -> Result<PathBuf, String> {
    std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")).map(PathBuf::from)
        .ok_or_else(|| "no home directory: neither USERPROFILE nor HOME is set".to_string())
}

/// The program `name` on the `PATH` (on Windows also `.exe`, `.cmd`, `.bat`:
/// what Node installs).
fn on_path(name: &str) -> Option<PathBuf> {
    let names: Vec<String> = if cfg!(windows) { vec![format!("{name}.exe"), format!("{name}.cmd"), format!("{name}.bat"), name.to_string()] } else { vec![name.to_string()] };
    std::env::var_os("PATH").and_then(|path| std::env::split_paths(&path)
        .filter(|dir| !dir.as_os_str().is_empty())
        .flat_map(|dir| names.iter().map(move |n| dir.join(n)))
        .find(|p| p.is_file()))
}

/// The skill at `path`. `Ok(false)` when a file that is not tapetum's is
/// there: it is left as it is.
fn write_skill(path: &Path, text: &str) -> std::io::Result<bool> {
    if let Ok(old) = std::fs::read_to_string(path) {
        if old == text { return Ok(true); }
        // (another skill with the same name: not tapetum's to replace)
        if !old.lines().take(8).any(|l| l.trim() == "name: tapetum") { return Ok(false); }
    }
    if let Some(dir) = path.parent() { std::fs::create_dir_all(dir)?; }
    std::fs::write(path, text)?;
    Ok(true)
}

/// Run `program` with `words`: whether it took, and what it said.
fn run_program(program: &Path, words: &[String], said: &mut String) -> (bool, String) {
    let output = match Command::new(program).args(words).output() {
        Err(e) => { said.push_str(&format!("{}: {e}", program.display())); return (false, String::new()); }
        Ok(o) => o,
    };
    let text = [String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr)].join("");
    if std::env::var_os("REA_SETUP_TRACE").is_some() {
        eprintln!("setup: ran {program:?} {words:?}: {}\n-- stdout\n{}-- stderr\n{}", output.status, String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    }
    // (the last lines, as an answer)
    let last = text.lines().rev().filter(|l| !l.trim().is_empty()).take(3).collect::<Vec<_>>().into_iter().rev()
        .map(|l| l.trim().chars().take(200).collect::<String>()).collect::<Vec<_>>().join("\n");
    (output.status.success(), last)
}

/// Whether an agent's refusal says the server is already registered.
fn already(said: &str) -> bool {
    let low = said.to_lowercase();
    ["already exists", "already configured", "already added", "already registered"].iter().any(|w| low.contains(w))
}

/// Connect the agents installed — `only`: that one alone. `project`: for the
/// current directory, not for all the user's work (Gemini CLI keeps a server
/// in the directory it is in, whatever is asked). `dry`: say what would be
/// done, do nothing.
pub fn run(only: Option<&str>, project: bool, dry: bool) -> Result<Vec<Outcome>, String> {
    if let Some(id) = only { agent(id)?; }
    let exe = std::env::current_exe().map_err(|e| format!("where tapetum is: {e}"))?;
    let mut out = Vec::new();
    for agent in AGENTS.iter().filter(|a| only.is_none_or(|o| o == a.id)) {
        let program = on_path(agent.id);
        let words = agent.command(&exe, project);
        let skill = agent.skill(project)?;
        let mut o = Outcome {
            agent: agent.id,
            program: program.as_ref().map_or_else(String::new, |p| p.display().to_string()),
            command: words.clone(),
            status: String::new(),
            said: String::new(),
            skill: String::new(),
        };
        o.status = match &program {
            None => "not installed".to_string(),
            Some(_) if dry => "would connect".to_string(),
            Some(program) => {
                let (ok, said) = run_program(program, &words, &mut o.said);
                o.said = said;
                if ok { "connected".to_string() }
                else if already(&o.said) {
                    // (it is registered already: registered again, so that it is this tapetum)
                    let mut ignored = String::new();
                    let _ = run_program(program, &agent.forget(project), &mut ignored);
                    let (again, said) = run_program(program, &words, &mut o.said);
                    o.said = said;
                    if again { "connected again".to_string() } else { "already connected".to_string() }
                } else { "failed".to_string() }
            }
        };
        if o.status != "failed" && o.status != "not installed" {
            if dry {
                o.skill = format!("{} (it would be written)", skill.display());
            } else {
                match write_skill(&skill, SKILL) {
                    Ok(true) => o.skill = skill.display().to_string(),
                    // (the skill is the lesser half: the tools work without it)
                    Ok(false) => { o.skill = String::new(); o.said.push_str(&format!("\n{}: another file is there, left as it is", skill.display())); }
                    Err(e) => { o.skill = String::new(); o.said.push_str(&format!("\n{}: {e}", skill.display())); }
                }
            }
        }
        out.push(o);
    }
    Ok(out)
}

/// The outcomes as a person reads them.
pub fn render(out: &[Outcome]) -> String {
    let mut text = String::from("tapetum setup\n");
    for o in out {
        let name = AGENTS.iter().find(|a| a.id == o.agent).map_or(o.agent, |a| a.name);
        let status = match o.status.as_str() {
            "not installed" => "not installed (not found on the PATH)".to_string(),
            "connected again" => "connected (it was already: registered again, so that it is this tapetum)".to_string(),
            "would connect" => "would connect".to_string(),
            s => s.to_string(),
        };
        text.push_str(&format!("  {:<11} {:<12} {status}\n", o.agent, name));
        if !o.program.is_empty() {
            text.push_str(&format!("      {} {}\n", o.agent, o.command.join(" ")));
        }
        if !o.skill.is_empty() { text.push_str(&format!("      skill  {}\n", o.skill)); }
        if !o.said.is_empty() { text.push_str(&o.said.lines().map(|l| format!("      {l}\n")).collect::<String>()); }
    }
    if out.iter().all(|o| o.status != "would connect") {
        text.push_str("Start a new session in your agent: it has tapetum's tools, and a skill that says which one answers which question.\n");
    }
    text
}
