from .aws import AwsSource
from .azure import AzureSource
from .gcp import GcpSource

SOURCES = {"aws": AwsSource, "gcp": GcpSource, "azure": AzureSource}


def get_source(provider: str, path):
    return SOURCES[provider](path)
