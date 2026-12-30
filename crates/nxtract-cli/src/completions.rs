#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(clippy::enum_variant_names)]
pub(crate) enum Shell {
    Bash,
    Zsh,
    Fish,
    PowerShell,
}

impl Shell {
    pub(crate) fn parse(name: &str) -> Result<Self, String> {
        match name.to_ascii_lowercase().as_str() {
            "bash" => Ok(Self::Bash),
            "zsh" => Ok(Self::Zsh),
            "fish" => Ok(Self::Fish),
            "powershell" | "pwsh" => Ok(Self::PowerShell),
            other => Err(format!(
                "Unsupported shell: {other}. Supported shells: bash, zsh, fish, powershell."
            )),
        }
    }

    pub(crate) fn script(self) -> &'static str {
        match self {
            Self::Bash => BASH_COMPLETION,
            Self::Zsh => ZSH_COMPLETION,
            Self::Fish => FISH_COMPLETION,
            Self::PowerShell => POWERSHELL_COMPLETION,
        }
    }
}

const BASH_COMPLETION: &str = r#"_nxtract_cli_paths() {
    local line; COMPREPLY=(); compopt -o filenames 2>/dev/null || true
    while IFS= read -r line; do COMPREPLY+=("${line}"); done < <(compgen "$1" -- "$2")
}
_nxtract_cli_completions() {
    local cur="${COMP_WORDS[COMP_CWORD]}" prev="${COMP_WORDS[COMP_CWORD-1]}"
    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "extract inspect detect status verify completions help version -h --help -V --version" -- "${cur}") )
        return 0
    fi
    case "${COMP_WORDS[1]}" in
        extract)
            case "${prev}" in
                -o|--output) _nxtract_cli_paths -d "${cur}"; return 0 ;;
                --partition) COMPREPLY=( $(compgen -W "update normal secure logo all" -- "${cur}") ); return 0 ;;
                --keys) _nxtract_cli_paths -f "${cur}"; return 0 ;;
            esac
            [[ "${cur}" == -* ]] && COMPREPLY=( $(compgen -W "-o --output --partition --keys --no-verify -q --quiet -h --help" -- "${cur}") ) || _nxtract_cli_paths -f "${cur}" ;;
        inspect)
            [[ "${prev}" == "--keys" ]] && { _nxtract_cli_paths -f "${cur}"; return 0; }
            [[ "${cur}" == -* ]] && COMPREPLY=( $(compgen -W "--keys -h --help" -- "${cur}") ) || _nxtract_cli_paths -f "${cur}" ;;
        detect)
            [[ "${prev}" == "--keys" ]] && { _nxtract_cli_paths -f "${cur}"; return 0; }
            [[ "${cur}" == -* ]] && COMPREPLY=( $(compgen -W "--keys -h --help" -- "${cur}") ) ;;
        status)
            if [[ "${cur}" == -* ]]; then COMPREPLY=( $(compgen -W "-h --help" -- "${cur}") )
            else
                local pos=0 i
                for ((i = 2; i < COMP_CWORD; i++)); do [[ "${COMP_WORDS[i]}" != -* ]] && ((pos++)); done
                [[ ${pos} -eq 0 ]] && _nxtract_cli_paths -d "${cur}" || _nxtract_cli_paths -f "${cur}"
            fi ;;
        verify)
            [[ "${prev}" == "-j" || "${prev}" == "--jobs" ]] && return 0
            [[ "${cur}" == -* ]] && COMPREPLY=( $(compgen -W "--ignore-meta -j --jobs -q --quiet -h --help" -- "${cur}") ) || _nxtract_cli_paths -d "${cur}" ;;
        completions)
            if [[ "${cur}" == -* ]]; then COMPREPLY=( $(compgen -W "-h --help" -- "${cur}") )
            elif [[ ${COMP_CWORD} -eq 2 ]]; then COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "${cur}") ); fi ;;
    esac
}
complete -o bashdefault -o default -F _nxtract_cli_completions nxtract-cli
"#;

const ZSH_COMPLETION: &str = r#"#compdef nxtract-cli
_nxtract-cli() {
    local -a commands=(
        'extract:Extract supported Switch package files'
        'inspect:Inspect supported Switch containers, archives, and asset files'
        'detect:Show detected config.json, prod.keys, and max key generation'
        'status:Check checkpoint resume status for an output folder and input list'
        'verify:Compare two extracted directory trees'
        'completions:Generate shell completion scripts'
        'help:Print help message'
        'version:Print version information'
    )
    local context state state_descr line; typeset -A opt_args
    _arguments -C '(-h --help)'{-h,--help}'[Print help message]' '(-V --version)'{-V,--version}'[Print version information]' '1:command:->command' '*::arg:->args'
    case "$state" in
        command) _describe -t commands 'nxtract-cli command' commands ;;
        args) case "${line[1]}" in
            extract) _arguments -s -S \
                '(-o --output)'{-o,--output}'[Output directory]:output directory:_files -/' \
                '--partition[Extract XCI partition(s) directly]:partition:(update normal secure logo all)' \
                '--keys[Override path to prod.keys]:keys file:_files -g "*.keys"' \
                '--no-verify[Skip SHA-256 verification for NUP/NX extraction]' \
                '(-q --quiet)'{-q,--quiet}'[Suppress progress updates]' '(-h --help)'{-h,--help}'[Print help message]' \
                '*:package file:_files -g "*.(nsp|nsz|xci|xcz|nup|nx|NSP|NSZ|XCI|XCZ|NUP|NX)"' ;;
            inspect) _arguments -s -S '--keys[Path to prod.keys]:keys file:_files -g "*.keys"' '(-h --help)'{-h,--help}'[Print help message]' '*:input file:_files' ;;
            detect) _arguments -s -S '--keys[Check a specific prod.keys file]:keys file:_files -g "*.keys"' '(-h --help)'{-h,--help}'[Print help message]' ;;
            status) _arguments -s -S '(-h --help)'{-h,--help}'[Print help message]' '1:output directory:_files -/' '*:package file:_files -g "*.(nsp|nsz|xci|xcz|nup|nx|NSP|NSZ|XCI|XCZ|NUP|NX)"' ;;
            verify) _arguments -s -S \
                '--ignore-meta[Skip .nxtract-state.json, extraction.json, and _nsp_work_*]' \
                '(-j --jobs)'{-j,--jobs}'[Number of parallel comparison workers]:jobs:' \
                '(-q --quiet)'{-q,--quiet}'[Suppress progress updates]' '(-h --help)'{-h,--help}'[Print help message]' \
                '1:first directory:_files -/' '2:second directory:_files -/' ;;
            completions) _arguments -s -S '(-h --help)'{-h,--help}'[Print help message]' '1:shell:(bash zsh fish powershell)' ;;
        esac ;;
    esac
}
if [ "$funcstack[1]" = "_nxtract-cli" ]; then _nxtract-cli "$@"; else compdef _nxtract-cli nxtract-cli; fi
"#;

const FISH_COMPLETION: &str = r#"# Fish completion for nxtract-cli
set -l c extract inspect detect status verify completions help version
set -l root "not __fish_seen_subcommand_from $c"
complete -c nxtract-cli -n $root -f
complete -c nxtract-cli -n $root -a extract -d "Extract supported Switch package files"
complete -c nxtract-cli -n $root -a inspect -d "Inspect supported Switch containers, archives, and asset files"
complete -c nxtract-cli -n $root -a detect -d "Show detected config.json, prod.keys, and max key generation"
complete -c nxtract-cli -n $root -a status -d "Check checkpoint resume status for an output folder and input list"
complete -c nxtract-cli -n $root -a verify -d "Compare two extracted directory trees"
complete -c nxtract-cli -n $root -a completions -d "Generate shell completion scripts"
complete -c nxtract-cli -n $root -a help -d "Print help message"
complete -c nxtract-cli -n $root -a version -d "Print version information"
complete -c nxtract-cli -n $root -s h -l help -d "Print help message"
complete -c nxtract-cli -n $root -s V -l version -d "Print version information"
complete -c nxtract-cli -n "__fish_seen_subcommand_from extract" -s o -l output -r -f -a "(__fish_complete_directories)" -d "Output directory"
complete -c nxtract-cli -n "__fish_seen_subcommand_from extract" -l partition -r -f -a "update normal secure logo all" -d "Extract XCI partition(s) directly"
complete -c nxtract-cli -n "__fish_seen_subcommand_from extract" -l keys -r -F -d "Override path to prod.keys"
complete -c nxtract-cli -n "__fish_seen_subcommand_from extract" -l no-verify -d "Skip SHA-256 verification for NUP/NX extraction"
complete -c nxtract-cli -n "__fish_seen_subcommand_from extract" -s q -l quiet -d "Suppress progress updates"
complete -c nxtract-cli -n "__fish_seen_subcommand_from extract" -s h -l help -d "Print help message"
complete -c nxtract-cli -n "__fish_seen_subcommand_from inspect" -l keys -r -F -d "Path to prod.keys"
complete -c nxtract-cli -n "__fish_seen_subcommand_from inspect" -s h -l help -d "Print help message"
complete -c nxtract-cli -n "__fish_seen_subcommand_from detect" -f
complete -c nxtract-cli -n "__fish_seen_subcommand_from detect" -l keys -r -F -d "Check a specific prod.keys file"
complete -c nxtract-cli -n "__fish_seen_subcommand_from detect" -s h -l help -d "Print help message"
complete -c nxtract-cli -n "__fish_seen_subcommand_from status" -s h -l help -d "Print help message"
complete -c nxtract-cli -n "__fish_seen_subcommand_from verify" -f -a "(__fish_complete_directories)"
complete -c nxtract-cli -n "__fish_seen_subcommand_from verify" -l ignore-meta -d "Skip .nxtract-state.json, extraction.json, and _nsp_work_*"
complete -c nxtract-cli -n "__fish_seen_subcommand_from verify" -s j -l jobs -r -d "Number of parallel comparison workers"
complete -c nxtract-cli -n "__fish_seen_subcommand_from verify" -s q -l quiet -d "Suppress progress updates"
complete -c nxtract-cli -n "__fish_seen_subcommand_from verify" -s h -l help -d "Print help message"
complete -c nxtract-cli -n "__fish_seen_subcommand_from completions; and not __fish_seen_subcommand_from bash zsh fish powershell" -f -a "bash zsh fish powershell"
complete -c nxtract-cli -n "__fish_seen_subcommand_from completions" -s h -l help -d "Print help message"
"#;

const POWERSHELL_COMPLETION: &str = r#"Register-ArgumentCompleter -Native -CommandName @('nxtract-cli', 'nxtract-cli.exe') -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $tokens = @($commandAst.CommandElements | ForEach-Object { $_.Extent.Text })
    $sub = if ($tokens.Count -ge 2) { $tokens[1] } else { $null }
    $prev = if ($tokens.Count -ge 2) { if ($wordToComplete -eq '') { $tokens[-1] } elseif ($tokens.Count -ge 3) { $tokens[-2] } }
    $emit = { param($items, $kind) foreach ($i in $items) { if ($i[0] -like "$wordToComplete*") { [System.Management.Automation.CompletionResult]::new($i[0], $i[0], $kind, $i[1]) } } }
    if ($tokens.Count -le 1 -or ($tokens.Count -eq 2 -and $wordToComplete -ne '')) {
        return & $emit @(
            @('extract','Extract supported Switch package files'), @('inspect','Inspect supported Switch containers, archives, and asset files'),
            @('detect','Show detected config.json, prod.keys, and max key generation'), @('status','Check checkpoint resume status for an output folder and input list'),
            @('verify','Compare two extracted directory trees'), @('completions','Generate shell completion scripts'),
            @('help','Print help message'), @('version','Print version information'),
            @('-h','Print help message'), @('--help','Print help message'), @('-V','Print version information'), @('--version','Print version information')
        ) 'ParameterValue'
    }
    if ($sub -eq 'extract' -and $prev -eq '--partition') {
        return & $emit (@('update','normal','secure','logo','all') | ForEach-Object { ,@($_, "XCI partition: $_") }) 'ParameterValue'
    }
    $h = @(@('-h','Print help message'), @('--help','Print help message'))
    $opts = @{
        extract = @(@('-o','Output directory'), @('--output','Output directory'), @('--partition','Extract XCI partition(s) directly'), @('--keys','Override path to prod.keys'), @('--no-verify','Skip SHA-256 verification for NUP/NX extraction'), @('-q','Suppress progress updates'), @('--quiet','Suppress progress updates')) + $h
        inspect = @(@('--keys','Path to prod.keys')) + $h
        detect = @(@('--keys','Check a specific prod.keys file')) + $h
        status = $h
        verify = @(@('--ignore-meta','Skip .nxtract-state.json, extraction.json, and _nsp_work_*'), @('-j','Number of parallel comparison workers'), @('--jobs','Number of parallel comparison workers'), @('-q','Suppress progress updates'), @('--quiet','Suppress progress updates')) + $h
        completions = $h
    }
    if ($wordToComplete -like '-*' -and $opts.ContainsKey($sub)) { return & $emit $opts[$sub] 'ParameterName' }
    if ($sub -eq 'completions' -and ($tokens.Count -le 2 -or ($tokens.Count -eq 3 -and $wordToComplete -ne ''))) {
        return & $emit (@('bash','zsh','fish','powershell') | ForEach-Object { ,@($_, "Generate $_ completions") }) 'ParameterValue'
    }
}
"#;

#[cfg(test)]
mod tests {
    use super::Shell;

    #[test]
    fn test_parse_shell_names_and_aliases() {
        for (input, expected) in [
            ("bash", Shell::Bash),
            ("BASH", Shell::Bash),
            ("zsh", Shell::Zsh),
            ("fish", Shell::Fish),
            ("powershell", Shell::PowerShell),
            ("pwsh", Shell::PowerShell),
            ("PowerShell", Shell::PowerShell),
        ] {
            assert_eq!(Shell::parse(input), Ok(expected));
        }
        assert!(
            Shell::parse("csh")
                .unwrap_err()
                .contains("Unsupported shell: csh")
        );
    }

    #[test]
    fn test_scripts_include_all_commands_and_flags() {
        let tokens = [
            "nxtract-cli",
            "extract",
            "inspect",
            "detect",
            "status",
            "verify",
            "completions",
            "update",
            "normal",
            "secure",
            "logo",
            "all",
        ];
        let flags = [
            "output",
            "partition",
            "keys",
            "no-verify",
            "quiet",
            "ignore-meta",
            "jobs",
        ];
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish, Shell::PowerShell] {
            let script = shell.script();
            assert!(!script.is_empty());
            for token in tokens {
                assert!(script.contains(token), "{shell:?} missing `{token}`");
            }
            for flag in flags {
                let expected = if shell == Shell::Fish {
                    format!("-l {flag}")
                } else {
                    format!("--{flag}")
                };
                assert!(script.contains(&expected), "{shell:?} missing `{expected}`");
            }
        }
    }
}
