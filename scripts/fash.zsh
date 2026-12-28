# Source at the end of ~/.zshrc, after prompt and widget configuration.
[[ -o interactive ]] || return
zmodload zsh/zle || return
autoload -Uz add-zle-hook-widget
_fash_line_init() {
    if [[ $CONTEXT == start && -z $BUFFER ]]; then
        zle -R
        print -rn -- $'\e]777;fash;prompt\a'
    fi
}
_fash_line_finish() {
    print -rn -- $'\e]777;fash;finish\a'
}
add-zle-hook-widget line-init _fash_line_init
add-zle-hook-widget line-finish _fash_line_finish
