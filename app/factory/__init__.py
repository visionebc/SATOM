"""The parts of the application factory (``create_app``), one module per concern.

Each one has ``register(app)``; ``create_app`` calls them in order, and the order
matters: Flask runs the ``before_request`` functions as they were registered.
"""
