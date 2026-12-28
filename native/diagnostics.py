"""Reduce pinned CLI error events to bounded hints. Never retain their text."""
import re

# Match the CLI wrapper at the start only. Never scrape arbitrary numbers,
# status-looking text embedded in a body, stderr, command output or replies.
_STATUS = re.compile(
    r"(?:unexpected status |exceeded retry limit, last status: )"
    r"(400|401|402|403|404|408|409|413|422|429|500|501|502|503|504)(?= |:|$)")
_HTTP = {401:"authentication", 402:"payment_required", 403:"access_denied",
         408:"request_timeout", 429:"rate_or_quota"}
_STREAM = "stream disconnected before completion: "
_PAUSE = re.compile(r"\b(?:account|service|access|api[ _-]?key|subscription)[ _-]+"
                    r"(?:(?:is|has been|temporarily)[ _-]+){0,2}"
                    r"(?:paused|suspended|disabled|deactivated)\b|"
                    r"(?:账号|账户|服务|密钥|接口)(?:已被|已|被)?(?:暂停|停用|封禁)")


def classify(message):
    if type(message) is not str:
        return None,"unknown",False
    text=message.lower()
    pause=bool(_PAUSE.search(text))
    match=_STATUS.match(text)
    if match:
        n=int(match[1])
        return n,_HTTP.get(n,"server_http" if n>=500 else "request_http"),pause
    if text.startswith(_STREAM+"stream closed before response.completed"):
        return None,"stream_incomplete",pause
    if text.startswith(_STREAM+"error sending request"):
        return None,"connection_error",pause
    if text.startswith(_STREAM):
        return None,"stream_failure",pause
    if "high demand" in text:
        # The pinned CLI can hide the actual status. Do not infer 500.
        return None,"capacity_hint",pause
    return None,"unknown",pause


class ExitEvidence:
    def __init__(self):
        self.signals=set()
        self.pause=False

    def observe(self,event,check):
        entry=event if event["type"]=="error" else event.get("error")
        msg=entry.get("message") if type(entry) is dict else None
        if check and type(msg) is str:
            check(msg.encode("utf-8","surrogatepass"))
        status,category,pause=classify(msg)
        self.signals.add((status,category))
        self.pause |= pause

    def summary(self,turn):
        if len(self.signals)==1:
            status,category=next(iter(self.signals))
        else:
            status=None
            category="conflicting" if self.signals else "unknown"
        if turn.issue:
            status,category=None,"event_protocol"
        if turn.completed:
            phase="after_turn"
        elif turn.commands:
            phase="tool_pending" if turn.done<len(turn.commands) else "after_tool"
        elif turn.messages:
            phase="after_message"
        elif turn.started:
            phase="before_tool"
        else:
            phase="before_turn"
        # Hints never authorize retry, resume or access. Use the existing
        # transport failure field for verified relay faults.
        return dict(http_status=status,category=category,pause_hint=self.pause,
                    phase=phase,action="stop_no_replay")
