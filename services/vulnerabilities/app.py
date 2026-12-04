"""Start the vulnerabilities Flask service: python -m services.vulnerabilities.app"""

import os
from shared.app_factory import create_app
from shared.config import service_port
from .routes import bp

app = create_app("vulnerabilities", [bp])
# Sprint II optimization: keep JSON keys in insertion order instead of sorting
# every object in large vulnerability lists.
app.json.sort_keys = False

if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=service_port("vulnerabilities"), debug=False, use_reloader=False)
