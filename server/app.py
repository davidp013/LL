from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from .models import SignalBundle, ScoreResponse
from .score_engine import score as score_fn

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # dev only; tighten later
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.post("/score", response_model=ScoreResponse)
def score_endpoint(bundle: SignalBundle):
    # TODO: reputation/blocklists here; if hit, return harmful immediately.
    return score_fn(bundle)
