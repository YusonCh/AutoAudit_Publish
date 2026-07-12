import pymysql

# Django  mysql backend deps MySQLdb API；PyMySQL registered by this name，无需 mysqlclient native extensions
pymysql.install_as_MySQLdb()

from .celery import app as celery_app

__all__ = ("celery_app",)


