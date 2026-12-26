# bash/zsh completion for appmesh CLI (appm) -*- shell-script -*-

_appm_global_flags="-H --host-url --home -F --forward-to --ca-cert --client-cert --client-key --no-verify --api-key --api-secret -n --namespace -v --verbose -h --help -V --version"

_appm() {
    local cur prev words cword

    if declare -f _init_completion >/dev/null 2>&1; then
        _init_completion || return
    else
        cur="${COMP_WORDS[COMP_CWORD]}"
        if [[ $COMP_CWORD -gt 0 ]]; then
            prev="${COMP_WORDS[COMP_CWORD-1]}"
        else
            prev=""
        fi
        words=("${COMP_WORDS[@]}")
        cword=$COMP_CWORD
    fi

    local commands="logon logoff logout loginfo ls list view add reg rm remove unreg enable disable restart run task chat exec shell get put rmfile label log config resource metric namespace auth group apply workflow wf"
    local workflow_commands="add get list ls rm remove run runs logs output cancel rerun detail inputs help"
    local namespace_commands="ls list create describe delete"
    local auth_commands="grant bind deny can effective ls list get"
    local group_commands="ls list create add-member remove-member get delete rm"

    local flags_logon="-u --username --password --password-stdin --device --browser --auth-access-url --auth-allow-http --login-timeout"
    local flags_logoff="--local-only"
    local flags_loginfo=""
    local flags_add="--app --cmd --description --working-dir --enabled --shell --session-login --health-check --docker-image --pid --begin-time --end-time --daily-begin --daily-end --interval --cron-schedule --memory-limit --virtual-memory --cpu-shares --stdout-backup-count --permission --metadata --env --secret-env --stop-grace-period --exit --exit-code-actions --stdin --force --depends-on"
    local flags_rm="--app --force"
    local flags_view="--long --show-output --pstree --app --log-index --follow --json"
    local flags_enable="--app --all"
    local flags_disable="--app --all"
    local flags_restart="--app --all"
    local flags_run="--app --cmd --description --working-dir --docker-image --docker-port --docker-volume --docker-network --metadata --env --shell --session-login --lifetime --timeout"
    local flags_exec="--shell --session-login --lifetime --timeout --retry --env"
    local flags_shell="--session-login --lifetime --timeout --retry --env"
    local flags_get="--remote --local --apply-permissions"
    local flags_put="--remote --local --apply-permissions"
    local flags_rmfile="--remote"
    local flags_task="--timeout"
    local flags_chat="-a --app -t --timeout --max-hours -e --env"
    local flags_label="--view --add --delete --label"
    local flags_log="--level"
    local flags_namespace=""
    local flags_namespace_create=""
    local flags_namespace_delete="--force"
    local flags_auth="--role --group --principal --service --action --resource --resource-name --app --subject"
    local flags_group=""
    local flags_group_create="-f --force"
    local flags_group_member=""
    local flags_apply="-f --file --dry-run"

    local cmd="" subcmd=""
    local i=1 token
    while [[ $i -lt $cword ]]; do
        token="${words[i]}"
        case "${token}" in
            -H|--host-url|--home|-F|--forward-to|--ca-cert|--client-cert|--client-key|--api-key|--api-secret|-n|--namespace)
                i=$((i + 2))
                continue
                ;;
            --host-url=*|--home=*|--forward-to=*|--ca-cert=*|--client-cert=*|--client-key=*|--api-key=*|--api-secret=*|--namespace=*)
                i=$((i + 1))
                continue
                ;;
            --)
                i=$((i + 1))
                continue
                ;;
        esac
        if [[ "${token}" != -* ]]; then
            if [[ -z "${cmd}" ]]; then
                cmd="${token}"
            elif [[ -z "${subcmd}" ]]; then
                case "${cmd}" in
                    workflow|wf|namespace|auth|group) subcmd="${token}" ;;
                esac
            fi
        fi
        i=$((i + 1))
    done

    case "${prev}" in
        --app)
            case "${cmd}" in
                view|list|ls|rm|remove|unreg|enable|disable|restart|add|reg|run)
                    local apps
                    apps="$(appm ls 2>/dev/null | awk 'NR>1 {print $2}')"
                    COMPREPLY=( $(compgen -W "${apps}" -- "${cur}") )
                    ;;
            esac
            return ;;
        -L|--level)
            COMPREPLY=( $(compgen -W "DEBUG INFO NOTICE WARN ERROR" -- "${cur}") )
            return ;;
        -Q|--exit)
            COMPREPLY=( $(compgen -W "restart standby keepalive remove" -- "${cur}") )
            return ;;
        -f)
            if [[ "${cmd}" == "apply" || ( "${cmd}" == "workflow" || "${cmd}" == "wf" ) && "${subcmd}" == "add" ]]; then
                if declare -f _filedir >/dev/null 2>&1; then _filedir; else COMPREPLY=( $(compgen -f -- "${cur}") ); fi
                return
            fi
            ;;
        -r|--remote|-l|--local|--stdin|--file|-m|--metadata|-j|--json)
            if declare -f _filedir >/dev/null 2>&1; then _filedir; else COMPREPLY=( $(compgen -f -- "${cur}") ); fi
            return ;;
        -H|--host-url|-F|--forward-to|-t|--timeout|-T|--lifetime|--auth-access-url|--login-timeout|-n|--namespace)
            return ;;
    esac

    if [[ -z "${cmd}" && "${cur}" != -* ]]; then
        COMPREPLY=( $(compgen -W "${commands}" -- "${cur}") )
        return
    fi

    if [[ -z "${subcmd}" && "${cur}" != -* ]]; then
        case "${cmd}" in
            workflow|wf) COMPREPLY=( $(compgen -W "${workflow_commands}" -- "${cur}") ); return ;;
            namespace)   COMPREPLY=( $(compgen -W "${namespace_commands}" -- "${cur}") ); return ;;
            auth)        COMPREPLY=( $(compgen -W "${auth_commands}" -- "${cur}") ); return ;;
            group)       COMPREPLY=( $(compgen -W "${group_commands}" -- "${cur}") ); return ;;
        esac
    fi

    if [[ "${cur}" == -* ]]; then
        local cmd_flags=""
        case "${cmd}" in
            logon)                      cmd_flags="${flags_logon}" ;;
            logoff|logout)              cmd_flags="${flags_logoff}" ;;
            loginfo)                    cmd_flags="${flags_loginfo}" ;;
            add|reg)                    cmd_flags="${flags_add}" ;;
            rm|remove|unreg)            cmd_flags="${flags_rm}" ;;
            view|list|ls)               cmd_flags="${flags_view}" ;;
            enable)                     cmd_flags="${flags_enable}" ;;
            disable)                    cmd_flags="${flags_disable}" ;;
            restart)                    cmd_flags="${flags_restart}" ;;
            run)                        cmd_flags="${flags_run}" ;;
            task)                       cmd_flags="${flags_task}" ;;
            chat)                       cmd_flags="${flags_chat}" ;;
            exec)                       cmd_flags="${flags_exec}" ;;
            shell)                      cmd_flags="${flags_shell}" ;;
            get)                        cmd_flags="${flags_get}" ;;
            put)                        cmd_flags="${flags_put}" ;;
            rmfile)                     cmd_flags="${flags_rmfile}" ;;
            label)                      cmd_flags="${flags_label}" ;;
            log)                        cmd_flags="${flags_log}" ;;
            namespace)
                case "${subcmd}" in
                    create)             cmd_flags="${flags_namespace_create}" ;;
                    delete)             cmd_flags="${flags_namespace_delete}" ;;
                    *)                  cmd_flags="${flags_namespace}" ;;
                esac
                ;;
            auth)                       cmd_flags="${flags_auth}" ;;
            group)
                case "${subcmd}" in
                    create)             cmd_flags="${flags_group_create}" ;;
                    add-member|remove-member)
                                        cmd_flags="${flags_group_member}" ;;
                    *)                  cmd_flags="${flags_group}" ;;
                esac
                ;;
            apply)                      cmd_flags="${flags_apply}" ;;
            workflow|wf)
                case "${subcmd}" in
                    add)                cmd_flags="-f --file" ;;
                    run)                cmd_flags="-e --input -f --follow" ;;
                    logs|cancel|rerun|detail)
                                        cmd_flags="-w --workflow" ;;
                    output)             cmd_flags="-w --workflow -j --job -s --step" ;;
                esac
                ;;
        esac
        COMPREPLY=( $(compgen -W "${cmd_flags} ${_appm_global_flags}" -- "${cur}") )
        return
    fi

    case "${cmd}" in
        get|put)
            if declare -f _filedir >/dev/null 2>&1; then _filedir; else COMPREPLY=( $(compgen -f -- "${cur}") ); fi
            ;;
    esac
}

# Shell-specific registration
if [[ -n "${ZSH_VERSION:-}" ]]; then
    if ! type bashcompinit >/dev/null 2>&1; then
        autoload -Uz bashcompinit && bashcompinit
    fi
    complete -F _appm appm
elif [[ -n "${BASH_VERSION:-}" ]]; then
    complete -F _appm appm
fi
