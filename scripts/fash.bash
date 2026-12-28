# Source at the end of ~/.bashrc, after prompt configuration.
if [[ $- == *i* && $PS1 != *'\e]777;fash;local\a'* ]]; then
    # A private Readline binding reports when a remote edit has finished.
    _fash_ready() {
        local LC_ALL=C
        if [[ $READLINE_LINE != *[![:print:]]* && ${#READLINE_LINE} -le 4096 ]]; then
            printf '\033]777;fash;line;%s;%s\007' "$READLINE_POINT" "$READLINE_LINE"
            READLINE_LINE=
            READLINE_POINT=0
        fi
    }
    if bind -x '"\e[99~":_fash_ready' 2>/dev/null; then
        PS1="${PS1%'\[\e]777;fash;prompt\a\]'}"
        PS1+='\[\e]777;fash;local\a\]'
    fi
fi
