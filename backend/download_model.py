from huggingface_hub import snapshot_download

import config


def main() -> None:
    model_path = snapshot_download(
        repo_id=config.IMAGE_MODEL_REPO,
        local_dir=str(config.IMAGE_MODEL_DIR),
        allow_patterns=[
            "config.json",
            "model.safetensors",
            "preprocessor_config.json",
        ],
        token=False,
    )
    print(f"Downloaded {config.IMAGE_MODEL_REPO} to {model_path}")


if __name__ == "__main__":
    main()