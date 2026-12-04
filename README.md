# NetArmor

Next-gen WAF and API gateway: Go inspection proxy, Redis sliding-window limiter, Node WebSocket analytics, Next.js console.

## Run
    cp .env.example .env      # set REDIS_PASSWORD and ADMIN_TOKEN
    docker compose up --build
    # proxy :8080   analytics :4000   console :3000

## Try it
    curl -A "Mozilla/5.0 (X11; Linux x86_64)" -H "Accept: */*" -H "Accept-Language: en" -H "Accept-Encoding: gzip" http://localhost:8080/            # 200
    curl -A "Mozilla/5.0 (X11; Linux x86_64)" -H "Accept: */*" -H "Accept-Language: en" -H "Accept-Encoding: gzip" "http://localhost:8080/?id=1'+UNION+SELECT+1--"   # 403 JSON
    curl http://localhost:8080/                                                                                                              # 403 (bot)
    for i in $(seq 150); do curl -s -o /dev/null -w "%{http_code}\n" -A "Mozilla/5.0 (X11; Linux x86_64)" -H "Accept: */*" -H "Accept-Language: en" -H "Accept-Encoding: gzip" http://localhost:8080/; done | sort | uniq -c   # 100x 200, then 429

## Production notes
- Put TLS on the proxy (TLS_CERT_FILE/TLS_KEY_FILE) and on the console/analytics behind your LB; use wss:// and https:// in PUBLIC_* URLs.
- Set TRUSTED_PROXIES to your LB CIDRs, otherwise the TCP peer is used as client IP.
- Start with WAF_MODE=detect to tune false positives, then switch to block.
- Rate limiter fails open if Redis is down (RATE_FAIL_OPEN=false to fail closed).
- API clients (curl, SDKs) score as bots: set BOT_EXEMPT_PREFIXES=/api/ or raise BOT_BLOCK_SCORE.
- Regex signatures are a baseline, not a complete defence; combine with input validation, parameterised queries and output encoding in the origin.
- Redis keys with TTL (rate limits) are evictable; rule toggles are not (volatile-lru).
