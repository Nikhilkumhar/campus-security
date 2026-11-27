from django.core.management.base import BaseCommand
from monitoring.ml_engine import train_and_save, MODEL_PATH


class Command(BaseCommand):
    help = 'Train the Isolation Forest model'

    def handle(self, *args, **options):
        train_and_save()
        self.stdout.write(self.style.SUCCESS(f'Model trained and saved to {MODEL_PATH}'))