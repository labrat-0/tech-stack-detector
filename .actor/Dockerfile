FROM apify/actor-python:3.12

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . ./

# Fingerprints: webappanalyzer (GPL-3.0), pinned in scripts/fetch_fingerprints.sh
RUN ./scripts/fetch_fingerprints.sh

CMD ["python", "-m", "src"]
