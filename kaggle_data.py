import kagglehub

# Download latest version
path = kagglehub.dataset_download("samahsadiq/multiversion-benign-malicious-qr-codes-dataset")

print("Path to dataset files:", path)