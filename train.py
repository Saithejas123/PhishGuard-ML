"""Train classifiers from labeled URLs; example data uses reserved .test hosts only."""
import argparse
import hashlib
import json
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
import sklearn
from sklearn.pipeline import Pipeline, FeatureUnion, make_pipeline
from sklearn.preprocessing import MaxAbsScaler
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.ensemble import GradientBoostingClassifier, VotingClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import GroupShuffleSplit
from features import hostname, sanitized_text, lexical, SanitizedText, LexicalFeatures

BASE=Path(__file__).resolve().parent
def generate_demo(path):
    """Generate fictional research examples, not live malicious URLs."""
    rng=np.random.default_rng(24)
    rows=[]
    harmless=["guide","docs","support","library","news","archive","resources","profile"]
    label_families={0:["catalog","study","public","community","research","reference"],
                    1:["verify","review","urgent","account","notice","update"]}
    for host_id in range(120):
        label=host_id%2
        # Overlapping label families prevent a trivially separable demo.
        family_class=label if rng.random()<.72 else 1-label
        family=str(rng.choice(label_families[family_class]))
        host=f"{family}-{rng.integers(100000,999999)}.test"
        for j in range(6):
            # Overlap paths across classes deliberately; group by host.
            route_class=label if rng.random()<.72 else 1-label
            route=str(rng.choice(harmless if route_class==0 else ["verify","confirm","session","update","support","account"]))
            scheme="http" if rng.random() < (.30 if label else .12) else "https"
            suffix="" if j<2 else f"?ref=demo{host_id}-{j}"
            url=f"{scheme}://{host}/{route}/{j}{suffix}"
            rows.append({"url":url,"type":"phishing" if label else "benign","group":host})
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True);pd.DataFrame(rows).to_csv(path,index=False)

def text_model(est):
    combined=FeatureUnion([
        ("text",make_pipeline(SanitizedText(),TfidfVectorizer(analyzer="char",ngram_range=(2,5),min_df=2,max_features=18000))),
        ("lexical",make_pipeline(LexicalFeatures(),MaxAbsScaler()))
    ])
    return make_pipeline(combined,est)

def model_set():
    return {
        "Logistic Regression":text_model(LogisticRegression(max_iter=1200,random_state=24,class_weight="balanced")),
        "Linear SVM":text_model(LinearSVC(random_state=24,class_weight="balanced")),
        "Gradient Boosting":make_pipeline(LexicalFeatures(sparse=False),GradientBoostingClassifier(random_state=24,n_estimators=80,max_depth=2))
    }
def load_data(path):
    df=pd.read_csv(path,dtype=str)
    if not {"url","type"}.issubset(df.columns): raise ValueError("CSV requires url and type columns.")
    df=df.dropna(subset=["url","type"]).copy()
    df["type"]=df["type"].str.strip().str.lower()
    if not df["type"].isin(["benign","phishing"]).all(): raise ValueError("Labels must be benign or phishing.")
    # Canonicalize credentials/query values out of duplicate grouping.
    df["host"]=df.url.map(hostname)
    df["fingerprint"]=df.url.map(sanitized_text)
    for url in df.url: lexical(url)  # fail early on invalid URLs and huge queries
    if (df.groupby("fingerprint").type.nunique()>1).any(): raise ValueError("Conflicting labels for equivalent URL patterns.")
    df=df.drop_duplicates("fingerprint")
    # Optional explicit group enables grouping by campaign/registered domain.
    df["group"]=df["group"].fillna(df["host"]) if "group" in df else df["host"]
    if (df.groupby("host").group.nunique()>1).any(): raise ValueError("Each hostname must map to one group.")
    df["label"]=df.type.map({"benign":0,"phishing":1})
    if len(df)<100 or df.label.nunique()!=2 or df.group.nunique()<10: raise ValueError("Provide at least 100 unique URLs, both classes and 10 groups.")
    return df

def split_groups(df):
    # Search a deterministic set of seeds for a split with both classes.
    for seed in range(24,44):
        tr,te=next(GroupShuffleSplit(n_splits=1,test_size=.25,random_state=seed).split(df,df.label,df.group))
        if df.iloc[tr].label.nunique()==2 and df.iloc[te].label.nunique()==2:
            return df.iloc[tr],df.iloc[te]
    raise ValueError("Could not build a grouped split with both labels.")

def evaluate(actual,pred):
    return {"accuracy":float(accuracy_score(actual,pred)),
            "precision":float(precision_score(actual,pred,zero_division=0)),
            "recall":float(recall_score(actual,pred,zero_division=0)),
            "f1":float(f1_score(actual,pred,zero_division=0)),
            "confusion_matrix":confusion_matrix(actual,pred,labels=[0,1]).tolist()}

def train(dataset=BASE/"data"/"demo_urls.csv",out=BASE/"artifacts",dataset_kind="synthetic"):
    dataset,out=Path(dataset),Path(out)
    if not dataset.exists():
        if dataset_kind!="synthetic": raise FileNotFoundError(dataset)
        generate_demo(dataset)
    df=load_data(dataset)
    training,test=split_groups(df)
    models=model_set()
    models["Hard Voting Ensemble"]=VotingClassifier([(str(i),m) for i,m in enumerate(models.values())],voting="hard")
    rows=[]
    for name,model in models.items():
        model.fit(training.url,training.label)
        rows.append({"model":name,**evaluate(test.label,model.predict(test.url))})
    report={"model_version":"1.0.0","dataset_kind":dataset_kind,"dataset_sha256":hashlib.sha256(dataset.read_bytes()).hexdigest(),
            "rows":len(df),"train_rows":len(training),"test_rows":len(test),
            "train_groups":int(training.group.nunique()),"test_groups":int(test.group.nunique()),"group_overlap":len(set(training.group)&set(test.group)),
            "split":"GroupShuffleSplit by hostname or supplied group","metrics":rows,"sklearn_version":sklearn.__version__}
    out.mkdir(parents=True,exist_ok=True)
    joblib.dump({"models":models,"report":report},out/"models.joblib",compress=3)
    (out/"metrics.json").write_text(json.dumps(report,indent=2))
    print(pd.DataFrame([{k:v for k,v in row.items() if k!="confusion_matrix"} for row in rows]).to_string(index=False))
    return report
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dataset",type=Path,default=BASE/"data"/"demo_urls.csv")
    p.add_argument("--output",type=Path,default=BASE/"artifacts")
    p.add_argument("--dataset-kind",choices=["synthetic","user-supplied"],default="synthetic")
    args=p.parse_args();train(args.dataset,args.output,args.dataset_kind)
