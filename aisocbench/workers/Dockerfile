FROM node:24-bookworm-slim
WORKDIR /app
COPY workers/package*.json ./
RUN npm ci --omit=dev --ignore-scripts --no-fund && rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx /root/.npm && apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
COPY workers/*.mjs ./
COPY workers/voice ./voice
USER node
ENV SOC_WORKER_HEALTH_PORT=4174
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:'+process.env.SOC_WORKER_HEALTH_PORT+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node","main.mjs"]
