# Guía para agentes

Proyecto: portal de citas médicas (Django 5, PostgreSQL).

## Cómo trabajar
- Instala dependencias con `pip install -r requirements/dev.txt`.
- Ejecuta `python manage.py test` y `ruff check .` antes de terminar.
- Las migraciones se generan con `makemigrations`; no edites migraciones existentes.
- Los datos de pacientes son sensibles: nunca los copies en issues, logs ni ejemplos.
- Si necesitas datos de prueba usa `python manage.py loaddata fixtures/demo.json`.

## Estilo
- Vistas basadas en clases; plantillas en `templates/<app>/`.
- Textos visibles con `gettext_lazy` para traducción.
