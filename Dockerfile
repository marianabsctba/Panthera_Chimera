FROM node:24-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
RUN npm run build

FROM python:3.12-slim
WORKDIR /app
COPY requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock && useradd -u 10001 -M chimera && mkdir /dados && chown chimera /dados
COPY chimera/ chimera/
COPY --from=web /web/dist web/dist
USER chimera
ENV CHIMERA_DADOS=/dados CHIMERA_HOST=0.0.0.0 PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
EXPOSE 8600
CMD ["python", "-m", "chimera"]
