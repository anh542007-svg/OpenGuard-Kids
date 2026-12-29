"""Independent, per-device screen-time counters for the family-defined app groups."""
TITLES={"study":"Học tập","games":"Trò chơi"}


def _group_hashes(group):
    return {
        pair[1].lower()
        for pair in group.get("hashes", [])
        if isinstance(pair, (list, tuple)) and len(pair) == 2 and isinstance(pair[1], str) and pair[1]
    }


def count_group(state,rules,foreground,seconds,foreground_hash=""):
    if (not foreground and not foreground_hash) or seconds<=0:
        return
    groups=rules.get("activity_groups",{})
    fg_hash=foreground_hash.lower() if isinstance(foreground_hash,str) else ""
    if fg_hash:
        for name,group in groups.items():
            if fg_hash in _group_hashes(group):
                counters=state.setdefault("group_used",{})
                counters[name]=counters.get(name,0)+seconds
                return
    fg=foreground.lower() if isinstance(foreground,str) else ""
    if fg:
        for name,group in groups.items():
            if fg in group.get("apps",[]):
                counters=state.setdefault("group_used",{})
                counters[name]=counters.get(name,0)+seconds
                return


def group_status(state,rules):
    statuses=[]
    blocked={}
    for name,group in rules.get("activity_groups",{}).items():
        title=TITLES.get(name,name)
        seconds=int(state.get("group_used",{}).get(name,0))
        limit=group["minutes"]
        statuses.append(dict(title=title,seconds=seconds,minutes=limit))
        if limit and seconds>=limit*60:
            blocked.update({exe:title for exe in group["apps"]})
    return statuses,blocked


def group_blocked_hashes(state,rules):
    blocked={}
    for name,group in rules.get("activity_groups",{}).items():
        title=TITLES.get(name,name)
        seconds=int(state.get("group_used",{}).get(name,0))
        limit=group.get("minutes")
        if limit and seconds>=limit*60:
            blocked.update({sha:title for sha in _group_hashes(group)})
    return blocked
