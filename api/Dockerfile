# Image de l'API et du service storage-init. Construite SANS Internet :
# toutes les dépendances viennent de vendor/wheels/ (roues Linux x86_64, Python 3.12).
# Pour ajouter une bibliothèque : voir vendor/README.md.
ARG HK_IMAGE_PYTHON=hk2026/python:3.12.11-slim
FROM ${HK_IMAGE_PYTHON}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_INDEX=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv
COPY vendor/wheels/ /wheels/
COPY api/requirements.txt /srv/requirements.txt
RUN pip install --no-cache-dir --no-index --find-links /wheels -r /srv/requirements.txt

COPY api/app/ /srv/app/
RUN useradd --system --uid 10001 --no-create-home hk
USER hk

EXPOSE 8080
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
