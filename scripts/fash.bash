# Source at the end of ~/.bashrc, after prompt configuration.
if [[ $- == *i* && $PS1 != *'\e]777;fash;prompt\a'* ]]; then
    PS1+='\[\e]777;fash;prompt\a\]'
fi
