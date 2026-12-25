# caar-mcp documentation site — static files served by nginx.
# The official nginx image's entrypoint envsubst-expands ${PORT} in templates
# (Railway injects PORT; ENV PORT=8080 covers local `docker run`).
FROM nginx:1.27-alpine

COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY public /usr/share/nginx/html

ENV PORT=8080

EXPOSE 8080