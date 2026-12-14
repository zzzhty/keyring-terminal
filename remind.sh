# Sourced by interactive Bash and Zsh. Never request a password on startup.
if [[ $- == *i* && -t 0 && -t 2 ]]; then
    case "$(/usr/bin/timeout 1s /usr/bin/busctl --user --timeout=800ms get-property \
        org.freedesktop.secrets /org/freedesktop/secrets/collection/login \
        org.freedesktop.Secret.Collection Locked 2>/dev/null)" in
        'b true')
            "$HOME/.local/share/keyring-terminal/keyring-reminder" --startup ||
                printf '%s\n' '密钥环已锁定，运行 unlock 解锁。' >&2
            ;;
        'b false') ;;
        *) printf '%s\n' '无法读取密钥环状态，可运行 unlock 检查。' >&2 ;;
    esac
fi
