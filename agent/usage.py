import re

EXE_NAME_RE = re.compile(r"[\w.+() -]{1,124}\.exe", re.IGNORECASE)


def app_name(value):
    return value.lower() if isinstance(value,str) and EXE_NAME_RE.fullmatch(value) else ""


class Usage:
    """Count foreground seconds with a monotonic delta, checkpointing short segments."""
    def __init__(self):
        self.name=""
        self.seconds=0.
        self.remainder={}

    def flush(self,emit):
        if self.name:
            amount=self.seconds+self.remainder.get(self.name,0.)
            whole=int(amount)
            self.remainder[self.name]=amount-whole
            if whole:
                emit("app_stop",self.name,whole)
        self.seconds=0.

    def sample(self,name,delta,emit):
        name=app_name(name)
        if name!=self.name or self.seconds>=10:
            self.flush(emit)
            if name and name!=self.name:
                emit("app_start",name)
            self.name=name
        if name and 0<=delta<=5:
            self.seconds+=delta
