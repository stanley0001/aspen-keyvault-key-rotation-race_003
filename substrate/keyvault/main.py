from fastapi import FastAPI

from keyvault import auth as auth_module
from keyvault.routes import auth as auth_routes
from keyvault.routes import keys as keys_routes
from keyvault.routes import protected as protected_routes


app = FastAPI(title="keyvault")
app.include_router(auth_routes.router)
app.include_router(keys_routes.router)
app.include_router(protected_routes.router)


@app.on_event("startup")
def _warm_caches() -> None:
    auth_module._force_cache_refresh()


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}
