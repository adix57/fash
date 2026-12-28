# Source at the end of ~/.zshrc, after prompt and widget configuration.
[[ -o interactive ]] || return
zmodload zsh/zle || return
autoload -Uz add-zle-hook-widget
_fash_line_init() {
    if [[ $CONTEXT == start && -z $BUFFER ]]; then
        zle -R
        print -rn -- $'\e]777;fash;local\a'
    fi
}
_fash_line_finish() {
    print -rn -- $'\e]777;fash;finish\a'
}
add-zle-hook-widget line-init _fash_line_init
add-zle-hook-widget line-finish _fash_line_finish

_fash_ready() {
    local LC_ALL=C
    if [[ $BUFFER != *[![:print:]]* && ${#BUFFER} -le 4096 ]]; then
        printf '\033]777;fash;line;%s;%s\007' "$CURSOR" "$BUFFER"
        BUFFER=
        CURSOR=0
        zle -R
        print -rn -- $'\e]777;fash;local\a'
    fi
}
zle -N _fash_ready
bindkey '\e[99~' _fash_ready
