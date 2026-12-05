"""Gunicorn configuration tuned for Render 512 MB RAM instances."""

import os

# Cap BLAS/OpenMP/OpenCV threads before worker processes import numpy/cv2/onnxruntime
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")
os.environ.setdefault("NUMEXPR_NUM_THREADS", "1")
os.environ.setdefault("OPENCV_NUM_THREADS", "1")

bind = f"0.0.0.0:{os.environ.get('PORT', '10000')}"
# Single worker avoids duplicating ~200MB+ ML/OCR memory across multiple workers on free tier
workers = 1
threads = 2
timeout = 120
graceful_timeout = 30
keepalive = 5
accesslog = "-"
errorlog = "-"
