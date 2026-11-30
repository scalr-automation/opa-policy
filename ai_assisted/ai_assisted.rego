package terraform

deny["AI-assisted changes require a policy override"] {
    input.tfrun.ai_assisted == true
}
