"""Start the notifications Flask service: python -m services.notifications.app"""

import os
from shared.app_factory import create_app
from shared.config import service_port
from .routes import bp

app = create_app("notifications", [bp])
# Sprint II optimization: keep JSON keys in insertion order instead of sorting
# every object in long notification lists.
app.json.sort_keys = False

if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=service_port("notifications"), debug=False, use_reloader=False)
