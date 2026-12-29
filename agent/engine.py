from datetime import datetime, timedelta, timezone
from agent.groups import count_group

VN = timezone(timedelta(hours=7))


def tick(state, rules, stamp, elapsed, active, idle, foreground="", foreground_hash=""):
    """stamp is server-aligned. elapsed is monotonic seconds since previous sample."""
    local = datetime.fromtimestamp(stamp, VN)
    day = local.date().isoformat()
    if day > state.get("day", ""):
        state.update(day=day, used=0., bonus=0, warned=[], grace=0., group_used={})
    if active and 0 <= elapsed <= 5:
        seconds=min(elapsed,max(0.,300-idle+elapsed))
        state["used"]+=seconds
        count_group(state,rules,foreground,seconds,foreground_hash=foreground_hash)
    budget = rules["weekend_minutes" if local.weekday() >= 5 else "weekday_minutes"]
    left = (budget + state["bonus"])*60 - state["used"]
    # Re-arm thresholds that are reachable again after a bonus or policy edit.
    state["warned"]=[threshold for threshold in state["warned"] if left<=threshold]
    messages = []
    if rules.get("pause_until",0)>stamp:
        state["grace"]=0.
        return max(0,int(left)),"",messages
    for threshold in [600,300,60]:
        if 0 < left <= threshold and threshold not in state["warned"]:
            state["warned"].append(threshold)
            if (budget + state["bonus"])*60 >= threshold and left > {600:300,300:60,60:0}[threshold]:
                messages.append(f"Còn tối đa {threshold//60} phút.")
    slot = local.hour*2+local.minute//30
    reason = ""
    if state.get("manual"):
        reason = "Phụ huynh yêu cầu tạm khóa."
    elif not rules["allowed_slots"][local.weekday()][slot]:
        reason = "Ngoài lịch sử dụng do phụ huynh đặt."
    elif left <= 0:
        if not state["grace"]:
            state["grace"] = stamp+60
            messages.append("Đã hết giờ. Em có 60 giây để lưu bài.")
        if stamp >= state["grace"]:
            reason = "Đã hết hạn mức của phụ huynh và 60 giây lưu bài."
    else:
        state["grace"] = 0.
    return max(0,int(left)),reason,messages
