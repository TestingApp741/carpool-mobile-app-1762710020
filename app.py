from flask import Flask, jsonify, send_from_directory, request, abort
from pathlib import Path
import os
import sys
import argparse
import random
import logging

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

# Initialize Flask app
app = Flask(__name__)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s",
)
logger = logging.getLogger("app")

# Configure JSON responses
app.config["JSONIFY_PRETTYPRINT_REGULAR"] = False
app.config["JSON_SORT_KEYS"] = False


@app.route("/")
def index():
    """
    Serve the smoke-test HTML page (test_index.html) from the current directory.
    This allows previewing the UI without requiring Flask static folders.
    """
    base_dir = Path(__file__).resolve().parent
    file_path = base_dir / "test_index.html"
    if not file_path.is_file():
        logger.error(f"Smoke-test HTML file not found: {file_path}")
        abort(404, description="Smoke-test HTML file not found.")
    return send_from_directory(base_dir, "test_index.html")


@app.route("/api/health")
def health():
    """
    Health check endpoint returning JSON status.
    """
    return jsonify({"status": "ok"})


def parse_cli_args():
    parser = argparse.ArgumentParser(description="Run the Carpool Flask server.")
    parser.add_argument(
        "--host",
        type=str,
        default=None,
        help="Host to listen on (default: 0.0.0.0)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Port to listen on (default: env PREVIEW_SERVER_PORT or PORT or random available port)",
    )
    args = parser.parse_args()
    return args


def get_default_host():
    # Default to all interfaces
    return "0.0.0.0"


def get_default_port():
    # Priority: PREVIEW_SERVER_PORT > PORT > random available port (1024-65535)
    for env_var in ("PREVIEW_SERVER_PORT", "PORT"):
        port_str = os.getenv(env_var)
        if port_str:
            try:
                port = int(port_str)
                if 1024 <= port <= 65535:
                    return port
                else:
                    logger.warning(
                        f"Environment variable {env_var}={port} is out of valid port range."
                    )
            except ValueError:
                logger.warning(f"Environment variable {env_var}={port_str} is not an integer.")
    # Fallback to random port
    return random.randint(1024, 65535)


if __name__ == "__main__":
    args = parse_cli_args()
    host = args.host if args.host else get_default_host()
    port = args.port if args.port else get_default_port()

    logger.info(f"Starting server on {host}:{port} (debug=False)")
    # Run with debug=False to avoid multiprocessing semaphore leaks
    app.run(host=host, port=port, debug=False)