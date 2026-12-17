FROM node:22-alpine
WORKDIR /app

COPY package*.json ./
RUN npm ci
COPY web/package*.json ./web/
RUN npm --prefix web ci

COPY . .
RUN npm run build && npm run web:build

EXPOSE 4200 4201
CMD ["node", "dist/src/bin.js"]
