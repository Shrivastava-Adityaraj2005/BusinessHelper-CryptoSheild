import geoip2.database

reader = geoip2.database.Reader("geoip/GeoLite2-City.mmdb")

def lookup_ip(ip):

    # Detect private IP ranges
    if ip.startswith("192.168") or ip.startswith("10.") or ip.startswith("172."):
        return {
            "lat": 13.0827,   # Chennai example
            "lon": 80.2707,
            "city": "Local Network",
            "country": "Private"
        }

    try:
        response = reader.city(ip)

        return {
            "lat": response.location.latitude,
            "lon": response.location.longitude,
            "city": response.city.name,
            "country": response.country.name
        }

    except:
        return None