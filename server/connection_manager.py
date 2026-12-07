"""
TernaryMessanger Real-Time WebSocket Connection Manager
Maintains active connections, dispatches encrypted packets, and broadcasts delivery status.
"""

import json
from typing import Dict, List
from fastapi import WebSocket

class ConnectionManager:
    def __init__(self):
        # Maps username -> List[WebSocket]
        self.active_connections: Dict[str, List[WebSocket]] = {}
        # Maps group_id -> set of active usernames in voice call
        self.group_call_rooms: Dict[str, set] = {}

    async def terminate_existing_sessions(self, username: str, reason: str = "Account logged in from another device or window"):
        """Terminates any existing active session for a user to strictly enforce single-session concurrency."""
        if username in self.active_connections:
            for old_socket in list(self.active_connections[username]):
                try:
                    await old_socket.send_text(json.dumps({
                        "type": "session_terminated",
                        "reason": reason
                    }))
                    await old_socket.close(code=4001)
                except Exception:
                    pass
            self.active_connections[username] = []

    async def connect(self, username: str, websocket: WebSocket):
        # Terminate any existing sessions before connecting new one
        await self.terminate_existing_sessions(username)
        await websocket.accept()
        if username not in self.active_connections:
            self.active_connections[username] = []
        self.active_connections[username].append(websocket)

    def disconnect(self, username: str, websocket: WebSocket):
        if username in self.active_connections:
            if websocket in self.active_connections[username]:
                self.active_connections[username].remove(websocket)
            if not self.active_connections[username]:
                del self.active_connections[username]
        # Also clean up from any group call rooms
        for gid, participants in list(self.group_call_rooms.items()):
            if username in participants:
                participants.discard(username)

    def join_group_call(self, group_id: str, username: str) -> List[str]:
        if group_id not in self.group_call_rooms:
            self.group_call_rooms[group_id] = set()
        peers = list(self.group_call_rooms[group_id])
        self.group_call_rooms[group_id].add(username)
        return peers

    def leave_group_call(self, group_id: str, username: str):
        if group_id in self.group_call_rooms:
            self.group_call_rooms[group_id].discard(username)
            if not self.group_call_rooms[group_id]:
                del self.group_call_rooms[group_id]

    def is_online(self, username: str) -> bool:
        return username in self.active_connections and len(self.active_connections[username]) > 0

    async def send_personal_message(self, message: dict, username: str) -> bool:
        """Sends message to all active sockets of a user. Returns True if delivered."""
        if username in self.active_connections:
            dead_sockets = []
            delivered = False
            for socket in self.active_connections[username]:
                try:
                    await socket.send_text(json.dumps(message))
                    delivered = True
                except Exception:
                    dead_sockets.append(socket)
            for dead in dead_sockets:
                self.active_connections[username].remove(dead)
            return delivered
        return False

    async def broadcast(self, message: dict, exclude: str = None):
        """Broadcasts a status or notification to all connected users."""
        payload = json.dumps(message)
        for user, sockets in list(self.active_connections.items()):
            if user == exclude:
                continue
            for socket in list(sockets):
                try:
                    await socket.send_text(payload)
                except Exception:
                    pass

    async def disconnect_all(self, username: str):
        """Forcefully disconnects and terminates all active sockets for a user."""
        if username in self.active_connections:
            for socket in list(self.active_connections[username]):
                try:
                    await socket.close(code=1008)
                except Exception:
                    pass
            del self.active_connections[username]

manager = ConnectionManager()
