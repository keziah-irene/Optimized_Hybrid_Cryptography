import boto3

s3 = boto3.client("s3")

def download_file(bucket, key, destination):
    s3.download_file(bucket, key, destination)