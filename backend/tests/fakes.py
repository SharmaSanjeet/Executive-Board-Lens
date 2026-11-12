from app.llm import LlmResponse


class FakeLlm:
    def __init__(self, responses: list[str]):
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def complete(self, system: str, user: str, max_tokens: int = 4096) -> LlmResponse:
        self.calls.append((system, user))
        return LlmResponse(
            text=self.responses.pop(0), model="fake-model",
            input_tokens=10, output_tokens=20,
        )
