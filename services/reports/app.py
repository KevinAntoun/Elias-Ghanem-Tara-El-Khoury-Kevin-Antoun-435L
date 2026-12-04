"""Start the reports Flask service: python -m services.reports.app"""

import os

from flask import jsonify
from werkzeug.exceptions import InternalServerError

from shared.app_factory import create_app
from shared.config import service_port
from .routes import bp

app = create_app("reports", [bp])


@app.errorhandler(InternalServerError)
def internal_error(_error):
    """Keep unexpected local failures out of the HTTP response body."""
    return jsonify({"status": "error", "message": "Unable to generate the report."}), 500


if __name__ == "__main__":
    app.run(host=os.getenv("HOST", "127.0.0.1"), port=service_port("reports"), debug=False, use_reloader=False)
