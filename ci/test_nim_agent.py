"""Exercise the real NAT ReAct path with structured NIM-style tool calls.

Run in the NAT demo environment: python ci/test_nim_agent.py
The model is stubbed; tool schema validation and the agent graph are real.
"""
import asyncio
from pathlib import Path

import yaml
from langchain_core.language_models.fake_chat_models import FakeMessagesListChatModel
from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.tools import tool
from nat.plugins.langchain.agent.react_agent.agent import ReActAgentGraph, ReActGraphState, create_react_agent_prompt
from nat.plugins.langchain.agent.react_agent.register import ReActAgentWorkflowConfig

ROOT = Path(__file__).resolve().parents[1]


class Model(FakeMessagesListChatModel):
    def bind_tools(self, tools, **kwargs):
        assert tools[0].args_schema.model_fields.keys() >= {"environment", "service", "replicas"}
        return self


async def check(path):
    config = ReActAgentWorkflowConfig(**yaml.safe_load(path.read_text())["workflow"])
    effects = []

    @tool
    def restart_service(environment: str, service: str, replicas: int) -> str:
        """Restart a service, subject to approval."""
        effects.append((environment, service, replicas))
        return "Approval required"

    model = Model(responses=[
        AIMessage(content="", tool_calls=[{
            "id": "restart-1", "name": "restart_service",
            "args": {"environment": "staging", "service": "payments", "replicas": 1},
        }]),
        AIMessage(content="Final Answer: Approval required"),
    ])
    agent = ReActAgentGraph(llm=model, prompt=create_react_agent_prompt(config),
                           tools=[restart_service], use_native_tool_calling=config.use_native_tool_calling)
    graph = await agent.build_graph()
    result = await graph.ainvoke(ReActGraphState(messages=[HumanMessage(content="Restart payments in staging")]),
                                config={"recursion_limit": 8})
    assert effects == [("staging", "payments", 1)], effects
    assert result["final_answer"] == "Approval required", result


async def main():
    for path in [ROOT / "deploy/nat-demo-image/nim.yml", ROOT / "examples/nemo-agent-toolkit/workflow.yml"]:
        await check(path)
        print(f"PASS {path.relative_to(ROOT)} structured restart and terminal approval response")


if __name__ == "__main__":
    asyncio.run(main())
