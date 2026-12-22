from .aws import AwsSource
from .gcp import GcpSource

SOURCES = {"aws": AwsSource, "gcp": GcpSource}


def get_source(provider: str, path):
    return SOURCES[provider](path)
