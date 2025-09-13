from fastapi import FastAPI
from .models import SignalBundle, ScoreResponse
from .score_engine import score as score_fn

app = FastAPI()

@app.post("/score", response_model=ScoreResponse)
def score_endpoint(bundle: SignalBundle):
    # TODO: reputation check (blocklist) before scoring → if hit, return harmful w/ reason
    return score_fn(bundle)
