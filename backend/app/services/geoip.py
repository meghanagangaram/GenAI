import httpx
from typing import Optional


GEOIP_CACHE: dict[str, dict] = {}


async def geolocate_ip(ip: str) -> dict:
    if not ip or ip in ("", "unknown"):
        return {"country": "Unknown", "city": "", "isp": "", "lat": 0, "lon": 0}

    if ip in GEOIP_CACHE:
        return GEOIP_CACHE[ip]

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,lat,lon,org,as")
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    result = {
                        "country": data.get("country", "Unknown"),
                        "city": data.get("city", ""),
                        "isp": data.get("isp", ""),
                        "org": data.get("org", ""),
                        "as": data.get("as", ""),
                        "lat": data.get("lat", 0),
                        "lon": data.get("lon", 0),
                    }
                    GEOIP_CACHE[ip] = result
                    return result
    except Exception:
        pass

    result = {"country": "Unknown", "city": "", "isp": "", "lat": 0, "lon": 0}
    GEOIP_CACHE[ip] = result
    return result


async def enrich_alerts_with_geo(alerts: list[dict]) -> list[dict]:
    import asyncio
    tasks = []
    for alert in alerts:
        ip = alert.get("source_ip", "")
        tasks.append(geolocate_ip(ip))

    results = await asyncio.gather(*tasks, return_exceptions=True)
    enriched = []
    for alert, geo in zip(alerts, results):
        if isinstance(geo, dict):
            alert["geo"] = geo
        else:
            alert["geo"] = {"country": "Unknown", "city": "", "isp": "", "lat": 0, "lon": 0}
        enriched.append(alert)
    return enriched
