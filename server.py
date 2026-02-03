from fastapi import FastAPI, APIRouter, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, EmailStr, ConfigDict
from typing import List, Optional, Literal
from datetime import datetime, timezone, timedelta
from passlib.context import CryptContext
from jose import JWTError, jwt


ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# Security
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()
SECRET_KEY = os.environ.get('SECRET_KEY', 'rbp-secret-key-change-in-production')
ALGORITHM = "HS256"

# Create the main app without a prefix
app = FastAPI()

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")

# Models
class UserBase(BaseModel):
    email: EmailStr
    name: str
    role: Literal["admin", "shop_owner", "customer"]

class UserRegister(UserBase):
    password: str
    phone_number: Optional[str] = None
    shop_name: Optional[str] = None
    address: Optional[str] = None
    shop_id: Optional[str] = None

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class User(UserBase):
    id: str
    status: Literal["pending", "active", "suspended"] = "pending"
    subscription_end: Optional[datetime] = None
    created_at: datetime
    shop_id: Optional[str] = None
    shop_name: Optional[str] = None
    phone_number: Optional[str] = None
    address: Optional[str] = None

class TokenResponse(BaseModel):
    token: str
    user: User

# Part/Accessory Models
class InventoryItemBase(BaseModel):
    name: str
    category: str
    description: Optional[str] = None
    price: float
    quantity: int
    image_url: Optional[str] = None

class InventoryItemCreate(InventoryItemBase):
    pass

class InventoryItem(InventoryItemBase):
    id: str
    shop_id: str
    item_type: Literal["part", "accessory"]
    likes: int = 0
    created_at: datetime

# Transaction Models
class TransactionBase(BaseModel):
    transaction_type: Literal["sale", "purchase", "debt_payment", "debt_received"]
    amount: float
    description: Optional[str] = None
    customer_name: Optional[str] = None
    supplier_name: Optional[str] = None

class TransactionCreate(TransactionBase):
    pass

class Transaction(TransactionBase):
    id: str
    shop_id: str
    status: Literal["paid", "unpaid"] = "unpaid"
    created_at: datetime

# Customer Models
class CustomerBase(BaseModel):
    name: str
    phone_number: Optional[str] = None
    email: Optional[EmailStr] = None

class CustomerCreate(CustomerBase):
    pass

class Customer(CustomerBase):
    id: str
    shop_id: str
    total_debt: float = 0.0
    created_at: datetime

# Message Models
class MessageBase(BaseModel):
    content: str

class MessageCreate(MessageBase):
    pass

class Message(MessageBase):
    id: str
    sender_id: str
    sender_name: str
    sender_role: str
    created_at: datetime

# Product Request Models
class ProductRequestBase(BaseModel):
    item_id: str
    item_name: str

class ProductRequestCreate(ProductRequestBase):
    pass

class ProductRequest(ProductRequestBase):
    id: str
    customer_id: str
    customer_name: str
    shop_id: str
    status: Literal["pending", "approved", "rejected"] = "pending"
    created_at: datetime

# Helper functions
def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_token(user_id: str, role: str) -> str:
    expire = datetime.now(timezone.utc) + timedelta(days=30)
    to_encode = {"sub": user_id, "role": role, "exp": expire}
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    try:
        token = credentials.credentials
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")
        if not user_id:
            raise HTTPException(status_code=401, detail="Invalid token")
        
        user_doc = await db.users.find_one({"id": user_id}, {"_id": 0})
        if not user_doc:
            raise HTTPException(status_code=401, detail="User not found")
        
        return User(**user_doc)
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

# Auth Routes
@api_router.post("/auth/register", response_model=dict)
async def register(data: UserRegister):
    # Check if user exists
    existing = await db.users.find_one({"email": data.email}, {"_id": 0})
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    # Create user
    user_dict = data.model_dump()
    user_dict['id'] = str(datetime.now(timezone.utc).timestamp())
    user_dict['password'] = hash_password(data.password)
    user_dict['status'] = 'pending' if data.role != 'admin' else 'active'
    user_dict['created_at'] = datetime.now(timezone.utc).isoformat()
    
    # Add trial period (30 days)
    if data.role == 'shop_owner':
        trial_end = datetime.now(timezone.utc) + timedelta(days=30)
        user_dict['subscription_end'] = trial_end.isoformat()
    
    await db.users.insert_one(user_dict)
    
    return {"message": "Registration successful. Waiting for admin approval." if data.role != 'admin' else "Registration successful"}

@api_router.post("/auth/login", response_model=TokenResponse)
async def login(data: UserLogin):
    user_doc = await db.users.find_one({"email": data.email}, {"_id": 0})
    if not user_doc or not verify_password(data.password, user_doc['password']):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    
    if user_doc['status'] == 'pending':
        raise HTTPException(status_code=403, detail="Account pending approval")
    
    if user_doc['status'] == 'suspended':
        raise HTTPException(status_code=403, detail="Account suspended")
    
    # Convert ISO strings to datetime
    if 'created_at' in user_doc and isinstance(user_doc['created_at'], str):
        user_doc['created_at'] = datetime.fromisoformat(user_doc['created_at'])
    if 'subscription_end' in user_doc and isinstance(user_doc['subscription_end'], str):
        user_doc['subscription_end'] = datetime.fromisoformat(user_doc['subscription_end'])
    
    user = User(**{k: v for k, v in user_doc.items() if k != 'password'})
    token = create_token(user.id, user.role)
    
    return TokenResponse(token=token, user=user)

@api_router.get("/auth/me", response_model=User)
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user

# Admin Routes
@api_router.get("/admin/pending-users", response_model=List[User])
async def get_pending_users(current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    users = await db.users.find({"status": "pending"}, {"_id": 0}).to_list(100)
    for user in users:
        if isinstance(user.get('created_at'), str):
            user['created_at'] = datetime.fromisoformat(user['created_at'])
        if isinstance(user.get('subscription_end'), str):
            user['subscription_end'] = datetime.fromisoformat(user['subscription_end'])
    
    return [User(**{k: v for k, v in u.items() if k != 'password'}) for u in users]

@api_router.post("/admin/approve-user/{user_id}")
async def approve_user(user_id: str, current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    result = await db.users.update_one(
        {"id": user_id},
        {"$set": {"status": "active"}}
    )
    
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="User not found")
    
    return {"message": "User approved"}

@api_router.post("/admin/reject-user/{user_id}")
async def reject_user(user_id: str, current_user: User = Depends(get_current_user)):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin only")
    
    result = await db.users.delete_one({"id": user_id})
    
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="User not found")
    
    return {"message": "User rejected and removed"}

# Inventory Routes (Parts & Accessories)
@api_router.post("/inventory/{item_type}", response_model=InventoryItem)
async def create_inventory_item(
    item_type: Literal["part", "accessory"],
    data: InventoryItemCreate,
    current_user: User = Depends(get_current_user)
):
    if current_user.role != "shop_owner":
        raise HTTPException(status_code=403, detail="Shop owners only")
    
    item_dict = data.model_dump()
    item_dict['id'] = str(datetime.now(timezone.utc).timestamp())
    item_dict['shop_id'] = current_user.shop_id or current_user.id
    item_dict['item_type'] = item_type
    item_dict['likes'] = 0
    item_dict['created_at'] = datetime.now(timezone.utc).isoformat()
    
    await db.inventory.insert_one(item_dict)
    
    item_dict['created_at'] = datetime.fromisoformat(item_dict['created_at'])
    return InventoryItem(**item_dict)

@api_router.get("/inventory/{item_type}", response_model=List[InventoryItem])
async def get_inventory_items(
    item_type: Literal["part", "accessory"],
    current_user: User = Depends(get_current_user)
):
    query = {"item_type": item_type}
    
    if current_user.role == "shop_owner":
        query["shop_id"] = current_user.shop_id or current_user.id
    elif current_user.role == "customer":
        if not current_user.shop_id:
            return []
        query["shop_id"] = current_user.shop_id
    
    items = await db.inventory.find(query, {"_id": 0}).to_list(1000)
    for item in items:
        if isinstance(item.get('created_at'), str):
            item['created_at'] = datetime.fromisoformat(item['created_at'])
    
    return [InventoryItem(**item) for item in items]

@api_router.put("/inventory/{item_id}", response_model=InventoryItem)
async def update_inventory_item(
    item_id: str,
    data: InventoryItemCreate,
    current_user: User = Depends(get_current_user)
):
    if current_user.role != "shop_owner":
        raise HTTPException(status_code=403, detail="Shop owners only")
    
    shop_id = current_user.shop_id or current_user.id
    result = await db.inventory.update_one(
        {"id": item_id, "shop_id": shop_id},
        {"$set": data.model_dump()}
    )
    
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Item not found")
    
    item = await db.inventory.find_one({"id": item_id}, {"_id": 0})
    if isinstance(item.get('created_at'), str):
        item['created_at'] = datetime.fromisoformat(item['created_at'])
    
    return InventoryItem(**item)

@api_router.delete("/inventory/{item_id}")
async def delete_inventory_item(
    item_id: str,
    current_user: User = Depends(get_current_user)
):
    if current_user.role != "shop_owner":
        raise HTTPException(status_code=403, detail="Shop owners only")
    
    shop_id = current_user.shop_id or current_user.id
    result = await db.inventory.delete_one({"id": item_id, "shop_id": shop_id})
    
    if result.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Item not found")
    
    return {"message": "Item deleted"}

# Like/Request Product (Customer)
@api_router.post("/inventory/{item_id}/like")
async def like_item(item_id: str, current_user: User = Depends(get_current_user)):
    if current_user.role != "customer":
        raise HTTPException(status_code=403, detail="Customers only")
    
    result = await db.inventory.update_one(
        {"id": item_id},
        {"$inc": {"likes": 1}}
    )
    
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Item not found")
    
    return {"message": "Item liked"}

@api_router.post("/product-requests", response_model=ProductRequest)
async def create_product_request(
    data: ProductRequestCreate,
    current_user: User = Depends(get_current_user)
):
    if current_user.role != "customer":
        raise HTTPException(status_code=403, detail="Customers only")
    
    if not current_user.shop_id:
        raise HTTPException(status_code=400, detail="No shop assigned")
    
    request_dict = data.model_dump()
    request_dict['id'] = str(datetime.now(timezone.utc).timestamp())
    request_dict['customer_id'] = current_user.id
    request_dict['customer_name'] = current_user.name
    request_dict['shop_id'] = current_user.shop_id
    request_dict['status'] = 'pending'
    request_dict['created_at'] = datetime.now(timezone.utc).isoformat()
    
    await db.product_requests.insert_one(request_dict)
    
    request_dict['created_at'] = datetime.fromisoformat(request_dict['created_at'])
    return ProductRequest(**request_dict)

@api_router.get("/product-requests", response_model=List[ProductRequest])
async def get_product_requests(current_user: User = Depends(get_current_user)):
    if current_user.role == "shop_owner":
        shop_id = current_user.shop_id or current_user.id
        requests = await db.product_requests.find({"shop_id": shop_id}, {"_id": 0}).to_list(1000)
    elif current_user.role == "customer":
        requests = await db.product_requests.find({"customer_id": current_user.id}, {"_id": 0}).to_list(1000)
    else:
        raise HTTPException(status_code=403, detail="Not authorized")
    
    for req in requests:
        if isinstance(req.get('created_at'), str):
            req['created_at'] = datetime.fromisoformat(req['created_at'])
    
    return [ProductRequest(**req) for req in requests]

# Transactions
@api_router.post("/transactions", response_model=Transaction)
async def create_transaction(
    data: TransactionCreate,
    current_user: User = Depends(get_current_user)
):
    if current_user.role != "shop_owner":
        raise HTTPException(status_code=403, detail="Shop owners only")
    
    trans_dict = data.model_dump()
    trans_dict['id'] = str(datetime.now(timezone.utc).timestamp())
    trans_dict['shop_id'] = current_user.shop_id or current_user.id
    trans_dict['status'] = 'unpaid' if data.transaction_type in ['sale', 'purchase'] else 'paid'
    trans_dict['created_at'] = datetime.now(timezone.utc).isoformat()
    
    await db.transactions.insert_one(trans_dict)
    
    trans_dict['created_at'] = datetime.fromisoformat(trans_dict['created_at'])
    return Transaction(**trans_dict)

@api_router.get("/transactions", response_model=List[Transaction])
async def get_transactions(current_user: User = Depends(get_current_user)):
    if current_user.role != "shop_owner":
        raise HTTPException(status_code=403, detail="Shop owners only")
    
    shop_id = current_user.shop_id or current_user.id
    transactions = await db.transactions.find({"shop_id": shop_id}, {"_id": 0}).to_list(1000)
    
    for trans in transactions:
        if isinstance(trans.get('created_at'), str):
            trans['created_at'] = datetime.fromisoformat(trans['created_at'])
    
    return [Transaction(**trans) for trans in transactions]

@api_router.put("/transactions/{trans_id}/status")
async def update_transaction_status(
    trans_id: str,
    status: Literal["paid", "unpaid"],
    current_user: User = Depends(get_current_user)
):
    if current_user.role != "shop_owner":
        raise HTTPException(status_code=403, detail="Shop owners only")
    
    shop_id = current_user.shop_id or current_user.id
    result = await db.transactions.update_one(
        {"id": trans_id, "shop_id": shop_id},
        {"$set": {"status": status}}
    )
    
    if result.modified_count == 0:
        raise HTTPException(status_code=404, detail="Transaction not found")
    
    return {"message": "Status updated"}

# Customers
@api_router.post("/customers", response_model=Customer)
async def create_customer(
    data: CustomerCreate,
    current_user: User = Depends(get_current_user)
):
    if current_user.role != "shop_owner":
        raise HTTPException(status_code=403, detail="Shop owners only")
    
    customer_dict = data.model_dump()
    customer_dict['id'] = str(datetime.now(timezone.utc).timestamp())
    customer_dict['shop_id'] = current_user.shop_id or current_user.id
    customer_dict['total_debt'] = 0.0
    customer_dict['created_at'] = datetime.now(timezone.utc).isoformat()
    
    await db.customers.insert_one(customer_dict)
    
    customer_dict['created_at'] = datetime.fromisoformat(customer_dict['created_at'])
    return Customer(**customer_dict)

@api_router.get("/customers", response_model=List[Customer])
async def get_customers(current_user: User = Depends(get_current_user)):
    if current_user.role != "shop_owner":
        raise HTTPException(status_code=403, detail="Shop owners only")
    
    shop_id = current_user.shop_id or current_user.id
    customers = await db.customers.find({"shop_id": shop_id}, {"_id": 0}).to_list(1000)
    
    for customer in customers:
        if isinstance(customer.get('created_at'), str):
            customer['created_at'] = datetime.fromisoformat(customer['created_at'])
    
    return [Customer(**customer) for customer in customers]

# Messages
@api_router.post("/messages", response_model=Message)
async def send_message(
    data: MessageCreate,
    current_user: User = Depends(get_current_user)
):
    msg_dict = data.model_dump()
    msg_dict['id'] = str(datetime.now(timezone.utc).timestamp())
    msg_dict['sender_id'] = current_user.id
    msg_dict['sender_name'] = current_user.name
    msg_dict['sender_role'] = current_user.role
    msg_dict['created_at'] = datetime.now(timezone.utc).isoformat()
    
    await db.messages.insert_one(msg_dict)
    
    msg_dict['created_at'] = datetime.fromisoformat(msg_dict['created_at'])
    return Message(**msg_dict)

@api_router.get("/messages", response_model=List[Message])
async def get_messages(current_user: User = Depends(get_current_user)):
    messages = await db.messages.find({}, {"_id": 0}).sort("created_at", 1).to_list(1000)
    
    for msg in messages:
        if isinstance(msg.get('created_at'), str):
            msg['created_at'] = datetime.fromisoformat(msg['created_at'])
    
    return [Message(**msg) for msg in messages]

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()