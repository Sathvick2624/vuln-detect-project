# Web app image for Render or Hugging Face Spaces (both build this file).
# It contains Python, the trained model, the Java compiler (for the error check) and the servlet API jars,
# so servlet code is compile-checked completely.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PORT=7860 JAVAC_HEAP=256m

# Java compiler (javac) for step 1 of the scan
RUN apt-get update \
 && apt-get install -y --no-install-recommends default-jdk-headless \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements-web.txt .
RUN pip install -r requirements-web.txt

# Servlet API jars (javax and jakarta) so code using HttpServlet etc. is compiled fully
RUN mkdir -p lib && python -c "import urllib.request as u; \
[u.urlretrieve('https://repo1.maven.org/maven2/' + p, 'lib/' + p.rsplit('/', 1)[1]) for p in ( \
'javax/servlet/javax.servlet-api/4.0.1/javax.servlet-api-4.0.1.jar', \
'jakarta/servlet/jakarta.servlet-api/6.0.0/jakarta.servlet-api-6.0.0.jar')]"

COPY . .

# run as a normal user (Hugging Face requires user id 1000)
RUN useradd -m -u 1000 app && chown -R app /app
USER app

EXPOSE 7860
HEALTHCHECK CMD python -c "import urllib.request,os; urllib.request.urlopen('http://127.0.0.1:%s/api/health' % os.environ.get('PORT','7860'), timeout=5)" || exit 1
# one worker (keeps memory low and keeps scan results in one place) with 4 threads for several users at once
CMD gunicorn --bind 0.0.0.0:${PORT} --workers 1 --threads 4 --timeout 180 webapp:app
