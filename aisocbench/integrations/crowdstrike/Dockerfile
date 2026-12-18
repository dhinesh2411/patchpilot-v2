FROM node:24-bookworm-slim
WORKDIR /app
# No third-party dependencies: the connector uses only Node built-ins.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx && apt-get update && apt-get upgrade -y && rm -rf /var/lib/apt/lists/*
COPY alerts-mcp.mjs ./
USER node
ENV CS_MCP_PORT=4181
HEALTHCHECK --interval=30s --timeout=3s CMD node -e "fetch('http://127.0.0.1:'+process.env.CS_MCP_PORT+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node","alerts-mcp.mjs"]
