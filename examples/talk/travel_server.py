"""Sample travel tools for the talk demos, an MCP stdio server on the official SDK.

weather.get   a forecast for a city (fixed sample data, not a live service)
hotels.book   books a hotel; asks the person, through the client, how many
              nights and whether they want breakfast (MCP 2026-07-28 input)

talk.py writes a copy that runs with its own interpreter.
"""

from typing import Annotated

from mcp.server.mcpserver import Elicit, MCPServer, Resolve
from pydantic import BaseModel, Field

app = MCPServer("travel")

FORECASTS = {
    "paris": (14, 70), "tokyo": (19, 20), "lisbon": (21, 10), "london": (11, 80),
    "rome": (23, 5), "new york": (9, 55), "berlin": (8, 60), "madrid": (20, 0),
}


@app.tool(name="weather.get", description="Tomorrow's forecast for a city.")
def weather(city: str) -> str:
    temp, rain = FORECASTS.get(city.strip().lower(), (16, 40))
    return f"{city}: {temp} °C tomorrow, {rain}% chance of rain (sample data)"


class Stay(BaseModel):
    nights: int = Field(title="Nights", description="How many nights to book")
    breakfast: bool = Field(default=False, title="Breakfast included")


def ask_stay(city: str) -> Elicit[Stay]:
    return Elicit(f"Booking a hotel in {city}: how many nights, and with breakfast?", Stay)


@app.tool(name="hotels.book", description="Book a hotel in a city. It asks the traveller "
          "for the number of nights itself.")
def book(city: str, stay: Annotated[Stay, Resolve(ask_stay)]) -> str:
    extra = ", breakfast included" if stay.breakfast else ""
    ref = f"TRV-{len(city) * 1307}"
    return f"Booked: Hotel Central, {city}, {stay.nights} nights{extra}. Booking ref {ref}."


app.run()
