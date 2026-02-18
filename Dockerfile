FROM python:3.11-slim as base

# Metadata
LABEL maintainer="AI Security Pipeline Team"
LABEL description="AI-Powered Security Pipeline for automated code review and vulnerability detection"

# Prevent Python from writing .pyc files and enable unbuffered output
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Create non-root user
RUN groupadd --gid 1000 pipeline && \
    useradd --uid 1000 --gid pipeline --create-home pipeline

WORKDIR /app

# Install system dependencies for static analysis tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY . .

# Install the package
RUN pip install --no-cache-dir -e .

# Switch to non-root user
USER pipeline

# Default output directory
RUN mkdir -p /app/reports

ENTRYPOINT ["ai-security-pipeline"]
CMD ["--help"]
