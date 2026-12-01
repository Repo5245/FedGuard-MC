import json, csv, shutil, sys
import matplotlib; matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
import numpy as np
P='/home/pranav/FedGuard-MC/'; O=P+'report/figures/'
for f in ['fig_convergence','fig_cd_diagram','fig_trust','fig_ablation','fig_drift']:
    shutil.copy(P+f'results/report/{f}.png',O+f+'.png')

def box(ax,x,y,w,h,t,fc,fs=9,bold=False):
    ax.add_patch(FancyBboxPatch((x,y),w,h,boxstyle='round,pad=0.01,rounding_size=0.015',fc=fc,ec='#333',lw=1))
    ax.text(x+w/2,y+h/2,t,ha='center',va='center',fontsize=fs,fontweight='bold' if bold else 'normal',wrap=True)
def arr(ax,x1,y1,x2,y2,c='#333',ls='-'):
    ax.annotate('',xy=(x2,y2),xytext=(x1,y1),arrowprops=dict(arrowstyle='->',color=c,lw=1.3,ls=ls))

# Architecture
fig,ax=plt.subplots(figsize=(11,6.2)); ax.set_xlim(0,1); ax.set_ylim(0,1); ax.axis('off')
clouds=[('Cloud A — AWS\n(VPC Flow Logs / Argus)',0.02),('Cloud B — Azure\n(VNet flow logs / CICFlowMeter)',0.35),('Cloud C — GCP\n(VPC flow logs / Zeek)',0.68)]
for name,x in clouds:
    ax.add_patch(FancyBboxPatch((x,0.04),0.30,0.62,boxstyle='round,pad=0.01',fc='#f4f7fb',ec='#5b7fa6',lw=1.2,ls='--'))
    ax.text(x+0.15,0.63,name,ha='center',va='center',fontsize=9.5,fontweight='bold')
    box(ax,x+0.02,0.49,0.26,0.07,'Raw flow logs (stay inside the cloud)','#ffffff',8)
    box(ax,x+0.02,0.38,0.26,0.08,'C1: parser → canonical block + mask\n+ private native adapter','#dbe9f6',8)
    box(ax,x+0.02,0.27,0.26,0.08,'C2: time-windowed flow graph\n+ edge GNN + energy score','#dff0d8',8)
    box(ax,x+0.02,0.16,0.26,0.08,'C4: drift test (KS on energy)\n+ replay buffer + explanations','#fcf3cf',8)
    box(ax,x+0.02,0.06,0.26,0.07,'Live detector → alerts / incidents','#f9e0e0',8)
    for a,b in [(0.49,0.46),(0.38,0.35),(0.27,0.24),(0.16,0.13)]: arr(ax,x+0.15,a,x+0.15,b)
    arr(ax,x+0.15,0.66,0.5 if x==0.35 else (0.42 if x<0.35 else 0.58),0.77,c='#1f5f99')
box(ax,0.25,0.76,0.50,0.12,'C3: CATA aggregation server (Flower, gRPC)\nper-cloud robust trust, norm clipping,\ndirection check, reputation memory','#e8daef',9,True)
box(ax,0.25,0.91,0.50,0.07,'SOC dashboard (Streamlit): live alerts, federation, explanations','#eeeeee',8.5)
arr(ax,0.5,0.88,0.5,0.91)
ax.text(0.77,0.70,'only shared GNN weights\nare exchanged',fontsize=8,color='#1f5f99',style='italic')
plt.tight_layout(); plt.savefig(O+'fig_architecture.png',dpi=200); plt.close()

# CATA flowchart
fig,ax=plt.subplots(figsize=(10,4.2)); ax.set_xlim(0,1); ax.set_ylim(0,1); ax.axis('off')
steps=['Receive client\nupdates Δ_i\n(tagged by cloud)','Group by\ncloud c','Clip each Δ_i to\ncloud median norm','Robust z-score of\ndistance to cloud\nmedian (MAD)','Trust s_i =\nGaussian(z) ×\n[cos(Δ_i, med) > 0]','Reputation\nr_i ← 0.7 r_i + 0.3 s_i\nexclude if r_i < 0.3','Cloud aggregate\n(trust × size)\n→ global mean\nweighted by mass']
w=0.125
for i,t in enumerate(steps):
    x=0.01+i*0.141
    box(ax,x,0.32,w,0.38,t,['#dbe9f6','#dbe9f6','#dff0d8','#dff0d8','#fcf3cf','#f9e0e0','#e8daef'][i],8)
    if i<len(steps)-1: arr(ax,x+w,0.51,x+0.141,0.51)
ax.text(0.5,0.12,'Clouds with < 3 clients: direction test against the global coordinate-wise median replaces the z-score',ha='center',fontsize=8.5,style='italic')
plt.tight_layout(); plt.savefig(O+'fig_cata.png',dpi=200); plt.close()

# Robustness grouped bars
rows=list(csv.reader(open(P+'results/report/table_robust.csv')))
hdr=rows[0][1:]; data={r[0]:[float(v.split('±')[0]) for v in r[1:]] for r in rows[1:]}
err={r[0]:[float(v.split('±')[1]) for v in r[1:]] for r in rows[1:]}
fig,ax=plt.subplots(figsize=(11,4.2)); n=len(data); bw=0.8/n; xs=np.arange(len(hdr))
cols=['#c0392b','#7f8c8d','#2980b9','#8e44ad','#27ae60','#e67e22']
for k,(m,v) in enumerate(data.items()):
    ax.bar(xs+k*bw-0.4+bw/2,v,bw,yerr=err[m],capsize=2,label=m,color=cols[k],edgecolor='black' if 'CATA' in m else 'none')
ax.set_xticks(xs); ax.set_xticklabels([h.replace('_',' ') for h in hdr]); ax.set_ylabel('Macro-F1'); ax.set_ylim(0,1)
ax.legend(ncol=6,fontsize=8,loc='upper center',bbox_to_anchor=(0.5,1.13)); ax.grid(axis='y',alpha=.3)
plt.tight_layout(); plt.savefig(O+'fig_robustness.png',dpi=200); plt.close()

# Zero-day
rows=list(csv.reader(open(P+'results/report/table_zeroday.csv')))[1:]
fams=['Recon','BruteForce','Malware']
fig,ax=plt.subplots(figsize=(8,3.8)); xs=np.arange(3); bw=0.2
series=[('Per-flow MLP + energy',2,'MLP + energy OOD','#95a5a6'),('GNN + energy (ours)',2,'GNN classifier only','#85c1e9'),('GNN + energy (ours)',3,'GNN + energy OOD (ours)','#1f5f99')]
series=[('Per-flow MLP + energy',2,'MLP classifier only','#d5d8dc'),('Per-flow MLP + energy',3,'MLP + energy OOD','#95a5a6'),('GNN + energy (ours)',2,'GNN classifier only','#85c1e9'),('GNN + energy (ours)',3,'GNN + energy OOD (ours)','#1f5f99')]
for k,(m,ci,lab,c) in enumerate(series):
    v=[float([r for r in rows if r[0]==f and r[1]==m][0][ci].split('±')[0]) for f in fams]
    ax.bar(xs+k*bw-0.3,v,bw,label=lab,color=c)
ax.set_xticks(xs); ax.set_xticklabels([f'Unseen: {f}' for f in fams]); ax.set_ylabel('Zero-day recall'); ax.set_ylim(0,1)
ax.legend(fontsize=8,ncol=2); ax.grid(axis='y',alpha=.3)
plt.tight_layout(); plt.savefig(O+'fig_zeroday.png',dpi=200); plt.close()

# Live federation
r=[json.loads(l) for l in open(P+'federation_real/rounds.jsonl')]; ev=[x for x in r if x['phase']=='eval']
R=[x['round'] for x in ev]
fig,ax=plt.subplots(figsize=(8,3.8))
for k,lab,c in [('macro_f1','Macro-F1','#1f5f99'),('attack_f1','Attack-F1','#27ae60'),('fpr','False-positive rate','#c0392b')]:
    ax.plot(R,[x['metrics'][k] for x in ev],'o-',ms=3,label=lab,color=c)
ax.set_xlabel('Federated round (live AWS + Azure + GCP, 6 clients)'); ax.set_ylim(0,1.02); ax.grid(alpha=.3); ax.legend(fontsize=8)
plt.tight_layout(); plt.savefig(O+'fig_live.png',dpi=200); plt.close()
print('ok')
