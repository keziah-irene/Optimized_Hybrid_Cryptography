import boto3
import os

s3 = boto3.client("s3")

PART_SIZE = 8 * 1024 * 1024  # 8MB

def multipart_upload(file_path, bucket, key):
    response = s3.create_multipart_upload(Bucket=bucket, Key=key)
    upload_id = response['UploadId']

    parts = []
    part_number = 1

    with open(file_path, "rb") as f:
        while True:
            data = f.read(PART_SIZE)
            if not data:
                break

            part = s3.upload_part(
                Bucket=bucket,
                Key=key,
                PartNumber=part_number,
                UploadId=upload_id,
                Body=data
            )

            parts.append({
                'PartNumber': part_number,
                'ETag': part['ETag']
            })

            part_number += 1

    s3.complete_multipart_upload(
        Bucket=bucket,
        Key=key,
        UploadId=upload_id,
        MultipartUpload={'Parts': parts}
    )