"""Aggregate the existing event schema into local-day and four-hour time buckets."""
from datetime import date, datetime, timedelta, timezone
import math

from fastapi import HTTPException

VN = timezone(timedelta(hours=7))
PERIODS = {"today":1,"week":7,"month":30,"day":1}
WEEKDAYS = ("T2","T3","T4","T5","T6","T7","CN")
COLORS = ("#6350ac","#ce794e","#568473","#5b79b2","#ad809a")


def compact(seconds):
    seconds=int(seconds)
    hours,minutes=divmod(seconds//60,60)
    if hours: return f"{hours} giờ {minutes:02d} phút" if minutes else f"{hours} giờ"
    if minutes: return f"{minutes} phút"
    return f"{seconds} giây"


def ring_parts(apps, total):
    if not total:
        return [],""
    top=list(apps[:4])
    rest=total-sum(row[1] for row in top)
    if rest: top.append(("Khác",rest))
    legend,stops=[],[]
    cumulative=0
    for (name,value),color in zip(top,COLORS):
        start=cumulative
        cumulative+=value
        legend.append(dict(name=name,seconds=value,part=round(value*100/total,1),color=color))
        stops.append(f"{color} {100*start/total:.4f}% {100*cumulative/total:.4f}%")
    return legend,", ".join(stops)


def report(db,child_id,period,selected_day=None,stamp=None):
    if period not in PERIODS:
        raise HTTPException(400,"Khoảng báo cáo không hợp lệ")
    moment=datetime.fromtimestamp(stamp,VN) if stamp is not None else datetime.now(VN)
    last_day=moment.date()
    if period=="day":
        try:
            last_day=date.fromisoformat(selected_day or "")
        except ValueError:
            raise HTTPException(400,"Chọn ngày trong lịch báo cáo") from None
        if not moment.date()-timedelta(days=89)<=last_day<=moment.date():
            raise HTTPException(400,"Ngày đã chọn nằm ngoài kỳ lưu trữ")
    ndays=PERIODS[period]
    first=last_day-timedelta(days=ndays-1)
    midnight=lambda day:int(datetime.combine(day,datetime.min.time(),tzinfo=VN).timestamp())
    start=midnight(first)
    # The previous period ends at the same local time for a partial current day.
    until=min(midnight(last_day+timedelta(days=1)),int(moment.timestamp())+1)
    where=" FROM event_log WHERE child_id=? AND ts>=? AND ts<? "
    args=(child_id,start,until)
    hours=db.exec_driver_sql("SELECT (ts+25200)/3600 AS h,SUM(duration_sec) AS sec"+where+
                            "AND type='app_stop' GROUP BY h",args).all()
    days=[first+timedelta(days=i) for i in range(ndays)]
    day_values=[0]*ndays
    hourly=[0]*24
    heat=[[0]*6 for _ in range(7)]
    first_local_hour=(start+25200)//3600
    for hour,seconds in hours:
        index,h=divmod(hour-first_local_hour,24)
        day_values[index]+=seconds
        hourly[h]+=seconds
        heat[days[index].weekday()][h//4]+=seconds
    total=sum(day_values)
    apps=db.exec_driver_sql("SELECT subject,SUM(duration_sec) val"+where+
                            "AND type='app_stop' GROUP BY subject HAVING val>0 ORDER BY val DESC,subject LIMIT 10",args).all()
    domains=db.exec_driver_sql("SELECT subject,COUNT(*) val"+where+
                               "AND type IN ('domain_query','blocked_domain') GROUP BY subject ORDER BY val DESC,subject LIMIT 10",args).all()
    blocked_sites=db.exec_driver_sql("SELECT subject,COUNT(*) val"+where+
                      "AND type='blocked_domain' GROUP BY subject ORDER BY val DESC,subject LIMIT 5",args).all()
    blocks=db.exec_driver_sql("SELECT COUNT(*)"+where+"AND type IN ('blocked_domain','blocked_app')",args).scalar_one()
    shift=ndays*86400
    previous=db.exec_driver_sql("SELECT SUM(duration_sec)"+where+"AND type='app_stop'",(child_id,start-shift,until-shift)).scalar_one()
    difference=total-previous if previous is not None else None
    legend,gradient=ring_parts(apps,total)
    if ndays==1:
        chart=[dict(label=f"{h:02d}h",value=v,day=None,show_label=h in (0,4,8,12,16,20,23)) for h,v in enumerate(hourly)]
    else:
        chart=[dict(label=d.strftime("%d/%m"),value=v,day=d.isoformat(),show_label=ndays<=7 or i in (0,6,12,18,24,ndays-1))
               for i,(d,v) in enumerate(zip(days,day_values))]
    maximum=max((p["value"] for p in chart),default=0)
    if maximum<=60: step=15
    elif maximum<=3600: step=300
    else: step=1800
    axis=max(step,math.ceil(maximum/step)*step)
    peak_hour=max(range(24),key=hourly.__getitem__) if total else None
    visits=[sum(row) for row in zip(*heat)]
    heat_max=max((v for row in heat for v in row),default=0)
    heat_rows=[(d,[dict(sec=v,level=0 if not v else math.ceil(4*v/heat_max)) for v in row]) for d,row in zip(WEEKDAYS,heat)]
    return dict(daily=list(zip([d.strftime("%d/%m") for d in days],day_values)),apps=apps,domains=domains,
                blocked_sites=blocked_sites,blocks=blocks,total=total,maximum=max(1,maximum),chart=chart,axis=axis,by_hour=ndays==1,
                start=days[0].strftime("%d/%m/%Y"),end=days[-1].strftime("%d/%m/%Y"),peak_hour=peak_hour,
                peak_sec=0 if peak_hour is None else hourly[peak_hour],period=period,previous=previous,diff=difference,
                average=total//ndays,active_days=sum(v>0 for v in day_values),days=ndays,
                legend=legend,gradient=gradient,heat_rows=heat_rows,band_totals=visits,
                top_share=legend[0]["part"] if legend else 0)
