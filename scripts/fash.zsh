# Source at the end of ~/.zshrc, after prompt and widget configuration.
[[ -o interactive ]] || return
zmodload zsh/zle || return
zmodload zsh/zleparameter || return
autoload -Uz add-zle-hook-widget

_fash_prompt() {
    local LC_ALL=C key widget bindings flags= i
    # Order matches ZSH_EDIT_KEYS in the client. Only advertise bindings to
    # built-in editing widgets; custom widgets may run commands.
    local -a keys=('^[d' '^[D' '^[[3;5~' '^[[3;3~' '^[^?' '^[^H'
        '^[c' '^[l' '^[u' '^[t' '^L')
    local -a names=(kill-word kill-word kill-word kill-word backward-kill-word
        backward-kill-word capitalize-word down-case-word up-case-word
        transpose-words clear-screen)
    bindings=$'\n'$(bindkey -M "$KEYMAP" 2>/dev/null)$'\n'
    for (( i = 1; i <= ${#keys}; i++ )); do
        key=$keys[i]
        widget=$names[i]
        if [[ ${widgets[$widget]} == builtin && $bindings == *$'\n'"\"$key\" $widget"$'\n'* ]]; then
            flags+=1
        else
            flags+=0
        fi
    done
    if [[ $bindings == *$'\n''"^[[98~" _fash_insert'$'\n'* &&
          $bindings == *$'\n''"^[[99~" _fash_ready'$'\n'* &&
          ${#WORDCHARS} -le 95 && $WORDCHARS != *[![:print:]]* ]]; then
        printf '\033]777;fash;keys;%s;%s\007' "$flags" "$WORDCHARS"
    fi
    print -rn -- $'\e]777;fash;local\a'
}

_fash_line_init() {
    if [[ $CONTEXT == start && -z $BUFFER ]]; then
        zle -R
        _fash_prompt
    fi
}
_fash_line_finish() {
    print -rn -- $'\e]777;fash;finish\a'
}
add-zle-hook-widget line-init _fash_line_init
add-zle-hook-widget line-finish _fash_line_finish

_fash_insert() {
    # Read the client's draft without a normal paste widget changing the kill
    # ring. The client still uses ordinary bracketed paste for actual pastes.
    local draft
    if zle .bracketed-paste draft; then
        LBUFFER+=$draft
    fi
}

_fash_ready() {
    local LC_ALL=C
    if [[ $BUFFER != *[![:print:]]* && ${#BUFFER} -le 4096 ]]; then
        printf '\033]777;fash;line;%s;%s\007' "$CURSOR" "$BUFFER"
        BUFFER=
        CURSOR=0
        zle -R
        _fash_prompt
    else
        # ZLE still owns this line, for example after Tab inserted a tab.
        print -rn -- $'\e]777;fash;remote\a'
    fi
}
zle -N _fash_insert
zle -N _fash_ready
for _fash_keymap in main emacs viins vicmd; do
    bindkey -M "$_fash_keymap" '\e[98~' _fash_insert
    bindkey -M "$_fash_keymap" '\e[99~' _fash_ready
done
unset _fash_keymap
