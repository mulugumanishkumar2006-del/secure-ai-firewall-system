from typing import List, Dict
from core.llm_gateway import LLMGateway

class SecureAgent:
    def __init__(self) -> None:
        self.gateway = LLMGateway()
        self.history: List[Dict[str, str]] = []

    def chat(self, user_message: str) -> str:
        """Process a conversational message from the user safely.
        
        Args:
            user_message: Untrusted user message string.
            
        Returns:
            The agent's reply.
        """
        # Append user message to history
        self.history.append({"role": "user", "content": user_message})
        
        # Route through the security gateway
        response = self.gateway.process_request(user_message)
        
        # Append assistant reply
        self.history.append({"role": "assistant", "content": response.response_content})
        
        return response.response_content

    def get_history(self) -> List[Dict[str, str]]:
        """Retrieve the conversational history of the current session."""
        return self.history

    def clear_history(self) -> None:
        """Reset the conversation history."""
        self.history = []
