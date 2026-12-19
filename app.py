"""Defensive URL analysis. No outbound requests, no user credentials, no submitted URL persistence."""
import os
from pathlib import Path
from functools import lru_cache
import joblib
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError
from features import MAX_URL, lexical, observed_signals

BASE=Path(__file__).resolve().parent
MODEL_PATH=Path(os.getenv("PHISH_MODEL_PATH",str(BASE/"artifacts"/"models.joblib")))
app=FastAPI(title="PhishGuard ML",version="1.0.0",description="Offline URL-pattern classification. Not a malware scanner or a guarantee of safety.")
app.mount("/static",StaticFiles(directory=BASE/"static"),name="static")

# FastAPI's default validation errors may echo input; omit URLs from errors.
@app.exception_handler(422)
async def unprocessable(request,exc):
    return JSONResponse(status_code=422,content={"detail":str(exc.detail) if hasattr(exc,"detail") else "Invalid request."})
from fastapi.exceptions import RequestValidationError
@app.exception_handler(RequestValidationError)
async def sanitize_errors(request,exc):
    return JSONResponse(status_code=422,content={"detail":"Invalid request format or length."})

class Scan(BaseModel):
    url:str=Field(min_length=1,max_length=MAX_URL)
class Batch(BaseModel):
    urls:list[str]=Field(min_length=1,max_length=100)

@lru_cache(maxsize=1)
def get_bundle():
    if not MODEL_PATH.is_file(): raise HTTPException(503,"Train the model with python train.py first.")
    return joblib.load(MODEL_PATH)

def analyze(value):
    try:
        features=lexical(value)
        signals=observed_signals(value)
    except ValueError:
        raise HTTPException(422,"Enter a valid HTTP(S) URL within the supported length and format.") from None
    bundle=get_bundle()
    results={name:int(model.predict([value])[0]) for name,model in bundle["models"].items()}
    votes={name:("phishing-like" if pred else "benign-like") for name,pred in results.items()}
    count=sum(v for n,v in results.items() if n!="Hard Voting Ensemble")
    return {"classification":votes["Hard Voting Ensemble"],"model_votes":votes,
            "positive_votes":count,"base_models":len(results)-1,"observed_signals":signals,
            "structural_features":features,"dataset_kind":bundle["report"]["dataset_kind"],
            "disclaimer":"Pattern-based demo; a benign-like prediction never establishes that a link is safe. Do not open unknown URLs."}

@app.get("/",include_in_schema=False)
def index():return FileResponse(BASE/"static"/"index.html")

@app.get("/api/health")
def health():return {"status":"ready" if MODEL_PATH.is_file() else "training_required"}

@app.post("/api/scan")
def scan(req:Scan):return analyze(req.url)

@app.post("/api/batch")
def batch(req:Batch):
    results=[]
    for i,value in enumerate(req.urls):
        try: results.append({"index":i,"result":analyze(value)})
        except HTTPException as exc:
            if exc.status_code==503: raise
            results.append({"index":i,"error":exc.detail})
    return {"results":results}

@app.get("/api/metrics")
def metrics():return get_bundle()["report"]

if __name__=="__main__":
    import uvicorn
    uvicorn.run(app,host="127.0.0.1",port=8001,access_log=False)
