import csv
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from pathlib import Path
root=Path(__file__).resolve().parent.parent/'data'
out=Path(__file__).resolve().parent.parent/'assets'
plt.rcParams['font.family']='DejaVu Sans'
plt.rcParams['axes.unicode_minus']=False
with (root/'performance.csv').open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
a={}
for phase in ['direct','agent']:
    y=sorted((int(z['sample']),float(z['value'])) for z in rows if z['phase']==phase and z['metric']=='dns_ms' and z['status']=='ok')
    print(phase,'n',len(y)); a[phase]=y
fig,ax=plt.subplots(figsize=(9.6,4.7))
for phase,label in [('direct','DNS trực tiếp'),('agent','DNS qua OGK')]:
    d=a[phase]
    ax.plot([v[0] for v in d],[v[1] for v in d],marker='o',markersize=2.8,linewidth=1.5,label=label)
ax.set(title='Độ trễ phân giải DNS trên Windows 11 (30 mẫu mỗi loại)',xlabel='Thứ tự mẫu',ylabel='Độ trễ (ms)',xlim=(1,30))
ax.grid(alpha=.25);ax.legend();fig.tight_layout();fig.savefig(out/'m4_dns_samples.png',dpi=190,bbox_inches='tight');plt.close(fig)
with (root/'policy.csv').open(encoding='utf-8-sig',newline='') as f: rows=list(csv.DictReader(f))
d=sorted((int(z['sample']),float(z['value'])/1000) for z in rows if z['metric']=='latency_ms' and z['status']=='ok')
print('policy n',len(d))
fig,ax=plt.subplots(figsize=(9.6,4.7))
ax.plot([v[0] for v in d],[v[1] for v in d],marker='o',markersize=3,linewidth=1.6)
ax.set(title='Thời gian đồng bộ chính sách Dashboard – Agent (30 mẫu)',xlabel='Thứ tự mẫu',ylabel='Độ trễ (giây)',xlim=(1,30))
ax.grid(alpha=.25);fig.tight_layout();fig.savefig(out/'m4_policy_samples.png',dpi=190,bbox_inches='tight');plt.close(fig)
