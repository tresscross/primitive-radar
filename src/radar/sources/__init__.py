from .aws import AwsSource
from .azure import AzureSource
from .gcp import GcpSource
from .graph import GraphSource

SOURCES = {"aws": AwsSource, "gcp": GcpSource, "azure": AzureSource, "graph": GraphSource}


def get_source(provider: str, path):
    return SOURCES[provider](path)
